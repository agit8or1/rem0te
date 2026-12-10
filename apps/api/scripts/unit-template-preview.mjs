#!/usr/bin/env node
// Tests for previewing approved templates and schedules (0.172, §162,
// auto.template-preview, auto.per-device-outcomes), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-template-preview.mjs
//
// Covered: the signer's approver counts (counts only, a disabled member
// counts for nothing, one person once, direct mode, customer sign-off);
// ActionsService.previewPlan over createPlan's own per-computer checks —
// a computer the reader cannot see is counted, never named; a refusal is
// shown with createPlan's own code and words and never thrown; nothing
// is audited, signed or created — and the approval read (not configured,
// unreachable, an older signer's unknown counts, never "nobody"); the
// template body's closed shape; the per-device tally (§89). No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const { approverCounts } = dist('approval-signer', 'core.js');
const { ActionsService } = dist('actions', 'actions.service.js');
const { SERVICE_RESTART, SCRIPT_RUN, expectedOf, catalogEntry } = dist('actions', 'catalog.js');
const { targetTally } = dist('actions', 'target-tally.js');
const { TemplatePreviewDto } = dist('automation', 'template-preview.service.js');
const { ConflictException, ForbiddenException, NotFoundException } = require(require.resolve('@nestjs/common', { paths: [join(here, '..')] }));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

// ── The signer's counts ──────────────────────────────────────────────────────
{
  const m = (userId, approve, customer = [], disabled = false) => ({ userId, name: userId, credentialId: `c-${userId}-${Math.random()}`, publicKey: 'k', counter: 0, approve, customer, disabled });
  const roster = { members: [m('alice', ['*']), m('alice', ['*']), m('bob', ['biz-a']), m('carol', ['biz-b']), m('dave', ['biz-a'], [], true), m('erin', [], ['biz-a'])] };
  const policy = { default: { customerSignoff: false }, businesses: { 'biz-a': { customerSignoff: true }, 'biz-d': { customerSignoff: false, approval: 'direct' } } };
  const a = approverCounts(roster, policy, 'biz-a');
  check('approvers: everyone for "*" and for the business, once each, disabled not counted', a.approvers === 2, j(a));
  check('customer approvers counted apart', a.customerApprovers === 1 && a.customerSignoff === true && a.approval === 'signed', j(a));
  check('counts only: no name, id or credential in the answer', j(Object.keys(a).sort()) === j(['approval', 'approvers', 'customerApprovers', 'customerSignoff']));
  const d = approverCounts(roster, policy, 'biz-d');
  check('direct mode is the policy\'s', d.approval === 'direct' && d.approvers === 1, j(d));
  check('another business: only "*" approvers', approverCounts(roster, policy, 'biz-z').approvers === 1);
}

// ── previewPlan over createPlan's own checks ────────────────────────────────
const ep = (id, extra = {}) => ({ id, name: id, hostname: id.toUpperCase(), customerId: 'biz-aaaaaaa1', customer: { name: 'Alpha' }, deviceClass: 'WORKSTATION', rustdeskNode: null, ...extra });
const calls = { signerSubmit: 0, audit: 0, created: 0 };
const svc = Object.create(ActionsService.prototype);
Object.assign(svc, {
  audit: { log: async () => { calls.audit++; }, logOrFail: async () => { calls.audit++; } },
  prisma: new Proxy({}, { get: () => new Proxy({}, { get: () => async () => { calls.created++; } }) }),
  signer: {
    configured: () => true,
    policy: async (b) => ({ status: 200, body: { approval: b === 'biz-direct1' ? 'direct' : 'signed', customerSignoff: false } }),
    approvers: async () => ({ status: 200, body: { approvers: 3, customerApprovers: 0 } }),
    submit: async () => { calls.signerSubmit++; },
  },
  admitTarget: async (_a, id) => {
    if (id === 'ep-hidden-1') throw new NotFoundException('Computer not found');
    if (id === 'ep-unreach1') throw new NotFoundException('Computer not found');
    return ep(id, id === 'ep-server-1' ? { deviceClass: 'SERVER' } : {});
  },
  assertTargetReady: async (_a, e, _action, _risk, _p, _many, audit) => {
    if (audit) throw new Error('the preview must not ask for an audit');
    if (e.id === 'ep-paused-1') throw new ForbiddenException({ code: 'CONTAINMENT_PAUSED', message: 'Actions are paused.' });
    if (e.id === 'ep-busy-001') throw new ConflictException({ code: 'ACTION_PENDING', message: 'still waiting', jobId: 'j' });
  },
});
const actor = { userId: 'u-1', isPlatformAdmin: false, capabilities: ['computers:view'], technician: null, machine: undefined };
{
  const out = await svc.previewPlan(actor, SERVICE_RESTART, ['ep-ok-00001', 'ep-hidden-1', 'ep-paused-1', 'ep-busy-001', 'ep-ok-00001', 'ep-unreach1'], null);
  check('a computer the reader cannot see or reach is counted, never named', out.hidden === 2 && !j(out.targets).includes('ep-hidden-1') && !j(out.targets).includes('ep-unreach1'));
  check('the same computer twice is one row', out.targets.filter((t) => t.endpointId === 'ep-ok-00001').length === 1);
  const paused = out.targets.find((t) => t.endpointId === 'ep-paused-1');
  const busy = out.targets.find((t) => t.endpointId === 'ep-busy-001');
  check('a refusal is shown with createPlan\'s own code and words', paused.eligible === false && paused.code === 'CONTAINMENT_PAUSED' && busy.code === 'ACTION_PENDING' && busy.why === 'still waiting');
  check('counts', j(out.counts) === j({ named: 3, eligible: 1, refused: 2, hidden: 2 }), j(out.counts));
  check('the risk is the catalog\'s own function over the named computers', out.risk === SERVICE_RESTART.risk(out.targets.map(() => ({ deviceClass: 'WORKSTATION' }))));
  check('the expected result is the catalog\'s, served as it is (§89)', j(out.expected) === j(expectedOf(SERVICE_RESTART)) && out.expected.rollback && out.expected.repeat);
  check('who approves: the signer\'s mode, approvals by risk and the counts', out.approval.signer === 'answered' && out.approval.mode === 'signed' && out.approval.approvalsRequired === 2 && out.approval.approvers === 3);
  check('it writes nothing, signs nothing, audits nothing', calls.signerSubmit === 0 && calls.audit === 0 && calls.created === 0 && out.writes === 'nothing', j(calls));
  const srv = await svc.previewPlan(actor, SERVICE_RESTART, ['ep-server-1'], null);
  check('a server is high risk, as createPlan decides it', srv.risk === 'high' || srv.risk === SERVICE_RESTART.risk([{ deviceClass: 'SERVER' }]));
}
{
  svc.admitTarget = async (_a, id) => ep(id, { customerId: 'biz-direct1' });
  const out = await svc.previewPlan(actor, SERVICE_RESTART, ['ep-ok-00001'], null);
  check('direct mode: no approvals, signed at the request', out.approval.mode === 'direct' && out.approval.approvalsRequired === 0 && out.approval.customerSignoff === false);
  svc.signer = { ...svc.signer, approvers: async () => ({ status: 404, body: {} }) };
  const old = await svc.previewPlan(actor, SERVICE_RESTART, ['ep-ok-00001'], null);
  check('a signer before 0.172: the counts are unknown, never zero', old.approval.approvers === null && old.approval.customerApprovers === null);
  svc.signer = { ...svc.signer, policy: async () => { throw new Error('down'); } };
  check('an unreachable signer says so', (await svc.previewPlan(actor, SERVICE_RESTART, ['ep-ok-00001'], null)).approval.signer === 'unreachable');
  svc.signer = { configured: () => false };
  check('no signer: not configured', (await svc.previewPlan(actor, SERVICE_RESTART, ['ep-ok-00001'], null)).approval.signer === 'not_configured');
  svc.admitTarget = async (_a, id) => ep(id, { customerId: id.endsWith('1') ? 'biz-aaaaaaa1' : 'biz-bbbbbbb2' });
  const two = await svc.previewPlan(actor, SERVICE_RESTART, ['ep-x-000001', 'ep-x-000002'], null);
  check('two customers: no approval read, and it says one customer is needed', two.oneCustomer === false && two.approval === null);
  check('an API key is refused', await svc.previewPlan({ ...actor, machine: { keyId: 'k' } }, SERVICE_RESTART, ['ep-x-000001'], null).then(() => false, () => true));
  check('parameters: allowed or not by the action\'s own schema, unknown when none given',
    (await svc.previewPlan(actor, SCRIPT_RUN, ['ep-x-000001'], { nonsense: 1 })).paramsAllowed === false && two.paramsAllowed === null);
}

// ── The template body ────────────────────────────────────────────────────────
{
  const ok = (b) => TemplatePreviewDto.safeParse(b).success;
  check('computers', ok({ actionId: 'windows.service.restart', version: 1, endpointIds: ['ep-aaaaaaaa'] }));
  check('a group with its customer', ok({ actionId: 'windows.service.restart', version: 1, groupId: 'grp-aaaaaa', businessId: 'biz-aaaaaa' }));
  check('a group without its customer: refused', !ok({ actionId: 'windows.service.restart', version: 1, groupId: 'grp-aaaaaa' }));
  check('both: refused', !ok({ actionId: 'windows.service.restart', version: 1, groupId: 'grp-aaaaaa', businessId: 'biz-aaaaaa', endpointIds: ['ep-aaaaaaaa'] }));
  check('an unknown field: refused', !ok({ actionId: 'windows.service.restart', version: 1, endpointIds: ['ep-aaaaaaaa'], approve: true }));
  check('a malformed id: refused', !ok({ actionId: 'windows.service.restart', version: 1, endpointIds: ['../x'] }));
  check('the catalog decides what exists', catalogEntry('cmd.exe', 1) === null);
}

// ── Per-device outcomes (§89's tally) ────────────────────────────────────────
{
  const t = targetTally([{ status: 'SUCCEEDED' }, { status: 'FAILED' }, { status: 'PENDING' }]);
  check('a tally counts each computer once and marks partial', t.total === 3 && t.succeeded === 1 && t.failed === 1 && t.partial === true, j(t));
}

// ── Sources: the preview path creates and signs nothing ─────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'actions', 'actions.service.ts'), 'utf8');
  const body = (name) => { const i = src.indexOf(`  async ${name}(`); return src.slice(i, src.indexOf('\n  }\n', i)); };
  const pv = body('previewPlan');
  check('previewPlan names no write, signer submit or audit', pv.length > 200 && !/\.(create|update|upsert|delete)\w*\(|signer\.submit|audit\.|admit\(|abuse/.test(pv));
  check('previewPlan runs createPlan\'s own checks', /this\.admitTarget\(/.test(pv) && /this\.assertTargetReady\(/.test(pv));
  const cp = body('createPlan');
  check('createPlan runs the same two', /this\.admitTarget\(/.test(cp) && /this\.assertTargetReady\(actor, ep, action, risk, r\.params, eps\.length > 1, true\)/.test(cp));
  check('the job view serves a tally', /tally: targetTally\(targets\)/.test(src));
  const auto = readFileSync(join(here, '..', 'src', 'automation', 'automation.service.ts'), 'utf8');
  const i = auto.indexOf('  async previewRun('); const run = auto.slice(i, auto.indexOf('\n  }\n', i));
  check('a schedule preview runs the sweep\'s own notReady as the author and writes nothing',
    /this\.notReady\(author/.test(run) && /this\.actors\.contextFor\(/.test(run) && !/\.(create|update|upsert|delete)\w*\(|createPlan|signer\.(submit|propose)|audit\./.test(run));
}

console.log(`template preview: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
