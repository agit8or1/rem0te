#!/usr/bin/env node
// Tests for patch policies (0.32), run against dist:
//
//   node apps/api/scripts/unit-patch-policy.mjs
//
// The pure evaluator the approval signer runs over a proposed ring plan
// (src/actions/patch-policy.ts), its maintenance-window arithmetic across
// timezones and DST changes, and the signer's own policy records — approval
// quorum, its signature over the approved policy, and signing a plan under
// one (src/approval-signer/core.ts). No database, no portal, no network.

import { createHash, createPublicKey, generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const P = require(join(dist, 'actions', 'patch-policy.js'));
const core = require(join(dist, 'approval-signer', 'core.js'));
const C = require(join(dist, 'actions', 'catalog.js'));
const { PLAN_SIGNING_PREFIX } = C;
const DR = require(join(dist, 'actions', 'device-result.js'));
import { deviceKey, signStatement, resultStatement, scanStatement } from './lib/device-sign.mjs';

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const iso = (s) => new Date(s).toISOString();
const sha = (s) => createHash('sha256').update(s).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');

// ── Window arithmetic ───────────────────────────────────────────────────────
{
  const z = (...a) => P.zonedToUtc(...a).toISOString();
  check('UTC is UTC', z(2026, 11, 14, 22, 0, 'UTC') === '2026-11-14T22:00:00.000Z', z(2026, 11, 14, 22, 0, 'UTC'));
  check('Chicago in July is UTC-5 (CDT)', z(2026, 7, 4, 22, 0, 'America/Chicago') === '2026-07-05T03:00:00.000Z', z(2026, 7, 4, 22, 0, 'America/Chicago'));
  check('Chicago in January is UTC-6 (CST)', z(2026, 1, 10, 22, 0, 'America/Chicago') === '2026-01-11T04:00:00.000Z', z(2026, 1, 10, 22, 0, 'America/Chicago'));
  check('Kolkata has a half-hour offset (UTC+5:30)', z(2026, 1, 1, 9, 0, 'Asia/Kolkata') === '2026-01-01T03:30:00.000Z', z(2026, 1, 1, 9, 0, 'Asia/Kolkata'));
  check('Chatham has a 45-minute offset (UTC+13:45 in its summer)', z(2026, 1, 1, 12, 0, 'Pacific/Chatham') === '2025-12-31T22:15:00.000Z', z(2026, 1, 1, 12, 0, 'Pacific/Chatham'));
  // New York springs forward at 02:00 on 2026-03-08: 02:30 never happens.
  check('NY spring-forward: the skipped 02:30 is where it would have been (03:30 EDT)', z(2026, 3, 8, 2, 30, 'America/New_York') === '2026-03-08T07:30:00.000Z', z(2026, 3, 8, 2, 30, 'America/New_York'));
  // New York falls back at 02:00 on 2026-11-01: 01:30 happens twice.
  check('NY fall-back: the repeated 01:30 is the earlier one (EDT)', z(2026, 11, 1, 1, 30, 'America/New_York') === '2026-11-01T05:30:00.000Z', z(2026, 11, 1, 1, 30, 'America/New_York'));
  // London falls back at 02:00 BST on 2026-10-25 (a zone east of UTC in summer).
  check('London fall-back: the repeated 01:30 is the earlier one (BST)', z(2026, 10, 25, 1, 30, 'Europe/London') === '2026-10-25T00:30:00.000Z', z(2026, 10, 25, 1, 30, 'Europe/London'));
  // Sydney springs forward at 02:00 AEST on 2026-10-04 (southern hemisphere).
  check('Sydney spring-forward: the skipped 02:30 is 03:30 AEDT', z(2026, 10, 4, 2, 30, 'Australia/Sydney') === '2026-10-03T16:30:00.000Z', z(2026, 10, 4, 2, 30, 'Australia/Sydney'));

  const sat = { days: ['sat'], start: '22:00', end: '04:00', timezone: 'America/Chicago' };
  const o = P.occurrenceAt(new Date('2026-11-15T05:00:00Z'), sat); // Sat 23:00 CST
  check('a window that crosses midnight contains its late-night hours', o && o.start.toISOString() === '2026-11-15T04:00:00.000Z' && o.end.toISOString() === '2026-11-15T10:00:00.000Z', JSON.stringify(o));
  const o2 = P.occurrenceAt(new Date('2026-11-15T09:30:00Z'), sat); // Sun 03:30 CST, still Saturday's window
  check('…and the early hours of the next day belong to the day it started', o2 && o2.start.toISOString() === '2026-11-15T04:00:00.000Z', JSON.stringify(o2));
  check('the end is exclusive', P.occurrenceAt(new Date('2026-11-15T10:00:00Z'), sat) === null);
  check('the start is inclusive', P.occurrenceAt(new Date('2026-11-15T04:00:00Z'), sat) !== null);
  check('another weekday is outside', P.occurrenceAt(new Date('2026-11-14T05:00:00Z'), sat) === null);
  const n = P.nextOccurrence(new Date('2026-11-11T12:00:00Z'), sat); // a Wednesday
  check('the next occurrence from a Wednesday is Saturday night', n && n.start.toISOString() === '2026-11-15T04:00:00.000Z', JSON.stringify(n));
  check('nextOccurrence honours an upper bound', P.nextOccurrence(new Date('2026-11-11T12:00:00Z'), sat, new Date('2026-11-14T00:00:00Z')) === null);
  // DST inside a window: 2026-03-08 (Sunday) 01:00–04:00 New York is two real hours; 2026-11-01 00:00–03:00 is four.
  const spring = P.occurrenceAt(new Date('2026-03-08T06:30:00Z'), { days: ['sun'], start: '01:00', end: '04:00', timezone: 'America/New_York' });
  check('a window across spring-forward lasts 2 real hours, by the local clock', spring && spring.end - spring.start === 2 * 3600_000, JSON.stringify(spring));
  const fall = P.occurrenceAt(new Date('2026-11-01T05:30:00Z'), { days: ['sun'], start: '00:00', end: '03:00', timezone: 'America/New_York' });
  check('a window across fall-back lasts 4 real hours, by the local clock', fall && fall.end - fall.start === 4 * 3600_000, JSON.stringify(fall));
  check('the same local window is a different UTC hour in summer and winter',
    P.occurrenceAt(new Date('2026-07-05T03:30:00Z'), sat.days.includes('sat') ? { ...sat } : sat)?.start.toISOString() === '2026-07-05T03:00:00.000Z');
  check('a timezone the runtime knows is valid', P.validTimezone('America/Chicago') && P.validTimezone('UTC'));
  check('an unknown or malformed timezone is not', !P.validTimezone('Mars/Olympus_Mons') && !P.validTimezone('../etc/passwd') && !P.validTimezone(''));
  check('localTime reports the local weekday', P.localTime(new Date('2026-11-15T05:00:00Z'), 'America/Chicago').weekday === 'sat' && P.localTime(new Date('2026-11-15T05:00:00Z'), 'Asia/Tokyo').weekday === 'sun');
  check('a window schema refuses an empty window and an unknown day',
    !P.PolicyWindow.safeParse({ days: ['sat'], start: '02:00', end: '02:00', timezone: 'UTC' }).success
    && !P.PolicyWindow.safeParse({ days: ['someday'], start: '02:00', end: '03:00', timezone: 'UTC' }).success
    && !P.PolicyWindow.safeParse({ days: ['sat'], start: '24:00', end: '03:00', timezone: 'UTC' }).success);
}

// ── Fixtures: one business, a canary and a ring of two ──────────────────────
const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441', UPD = 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83';
const BIZ = 'biz_acme_0001';
/** Each computer's own result key (v0.34): DEV holds the private halves, as only the computers would. */
const DEV = {};
const pc = (name) => {
  const endpointId = `ep_${name.toLowerCase()}_0001`;
  DEV[endpointId] = deviceKey();
  return { endpointId, hostname: name, rustdeskId: String(100000000 + Math.floor(Math.random() * 8e8)), deviceSecretSha256: sha(name), resultKey: DEV[endpointId].key };
};
const CANARY = pc('CANARY'), R1A = pc('R1A'), R1B = pc('R1B'), OTHER = pc('OTHER');
const CU = { updateId: '5a1b2c3d-0000-4000-8000-000000000001', revision: 201, kb: 'KB5044284', title: '2026-11 Cumulative Update', className: 'Security Updates', severity: 'Critical' };
const NET = { updateId: '5a1b2c3d-0000-4000-8000-000000000002', revision: 3, kb: 'KB5044099', title: '.NET update', className: 'Updates', severity: null };
const id = (u) => ({ updateId: u.updateId, revision: u.revision });
const key = (u) => `${u.updateId}@${u.revision}`;
// Friday 22:00 America/Chicago (CST) on 2026-11-13 = 04:00Z on the 14th.
const NOW = new Date('2026-11-14T04:00:00Z');
const AUTHOR = { userId: 'user_author01', name: 'Owen' };

function doc(over = {}) {
  return {
    schema: 'rem0te-patch-policy/1', policyId: hex(16), name: 'Acme security', businessId: BIZ, businessName: 'Acme',
    rings: [[CANARY], [R1A, R1B]], allow: { classifications: [SEC] }, soakHours: 0, failureThreshold: 0,
    window: { days: ['fri'], start: '21:00', end: '03:00', timezone: 'America/Chicago' }, reboot: 'never',
    createdAt: iso(NOW.getTime() - 3600_000), expiresAt: iso(NOW.getTime() + 30 * 86_400_000), createdBy: AUTHOR, reason: 'Security updates for Acme, weekly', ...over,
  };
}
const approvals = [
  { userId: 'user_olivia01', name: 'Olivia', role: 'approver', credentialSha256: sha('o'), at: iso(NOW.getTime() - 1800_000) },
  { userId: 'user_quinn001', name: 'Quinn', role: 'approver', credentialSha256: sha('q'), at: iso(NOW.getTime() - 1700_000) },
];
function state(d, over = {}) {
  return { doc: d, digest: P.policyDigest(d), status: 'ACTIVE', approvals, signatureValid: true, revokedAt: null, ledger: [], ...over };
}
const target = (c) => ({ endpointId: c.endpointId, businessId: BIZ, businessName: 'Acme', hostname: c.hostname, deviceClass: 'WORKSTATION', rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256 });
function plan(d, { ring = 0, computers = [CANARY], updates = [CU], dep = 'dep_acme_0001', nb = NOW, hours = 3, allow, reboot = 'never', requester = AUTHOR, display } = {}) {
  return {
    schema: 'rem0te-action-plan/1', jobId: hex(16), action: { id: 'windows.update.install', version: 1 },
    artifact: { target: 'windows/rem0te-agent.exe', sha256: sha('agent') },
    params: { updates: updates.map(id), reboot, ...(allow === null ? {} : { allow: allow ?? P.allowParams(d.allow) }) },
    targets: computers.map(target), requestedBy: { ...requester, via: 'portal' }, origin: { kind: 'technician', ticketRef: null },
    reason: `${d.name} — ring ${ring}`, policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false },
    window: { notBefore: iso(nb), notAfter: iso(nb.getTime() + hours * 3600_000) },
    display: display ?? { updates: updates.map((u) => ({ ...u })), deployment: { id: dep, name: 'Acme security — 2026-11-13', ring, rings: d.rings.length }, policy: { id: d.policyId, name: d.name, digest: P.policyDigest(d) } },
    createdAt: iso(NOW), approvers: [], signedAt: null,
  };
}
const evaluate = (s, p, { digest, evidence = null, now = NOW, customerSignoff = false } = {}) => P.evaluatePolicyPlan(s, { plan: p, policyDigest: digest ?? s.digest, evidence }, { now, customerSignoff });
const code = (r) => (r.ok ? 'ok' : r.code);

// ── The evaluator: each refusal ─────────────────────────────────────────────
{
  const d = doc();
  const s = state(d);
  check('a canary plan inside the policy is accepted', evaluate(s, plan(d)).ok, JSON.stringify(evaluate(s, plan(d))));
  let r = evaluate(s, plan(d, { computers: [R1A] }));
  check('a computer outside the ring (a ring-1 computer as the canary) → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));
  r = evaluate(s, plan(d, { computers: [OTHER] }));
  check('a computer outside the policy → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));
  const reenrolled = plan(d); reenrolled.targets[0].deviceSecretSha256 = sha('re-enrolled');
  check('the approved computer re-enrolled (another device secret) → computer_not_in_policy', code(evaluate(s, reenrolled)) === 'computer_not_in_policy');
  const moved = plan(d); moved.targets[0].businessId = 'biz_birch_0001';
  check('the approved computer claimed for another business → computer_not_in_policy', code(evaluate(s, moved)) === 'computer_not_in_policy');
  r = evaluate(s, plan(d, { updates: [NET] }));
  check('an update of a class the policy does not install (Updates, under Security-only) → class_not_allowed', code(r) === 'class_not_allowed', code(r));
  const relabelled = plan(d, { updates: [NET] }); relabelled.display.updates[0].className = 'Drivers';
  check('a driver label → class_not_allowed', code(evaluate(s, relabelled)) === 'class_not_allowed');
  const dSev = doc({ allow: { classifications: [SEC, UPD], severities: ['Critical'] } });
  r = evaluate(state(dSev), plan(dSev, { updates: [NET] }));
  check('an update of a severity the policy does not install (Unrated, under Critical-only) → severity_not_allowed', code(r) === 'severity_not_allowed', code(r));
  const dKb = doc({ allow: { classifications: [SEC], excludeKbs: ['KB5044284'] } });
  r = evaluate(state(dKb), plan(dKb));
  check('an excluded KB → kb_excluded', code(r) === 'kb_excluded', code(r));
  r = evaluate(s, plan(d, { allow: { classifications: [SEC, UPD].sort() } }));
  check('a plan whose filter is wider than the policy\'s → filter_mismatch', code(r) === 'filter_mismatch', code(r));
  r = evaluate(s, plan(d, { allow: null }));
  check('a plan with no filter at all (the agent would install any eligible class) → filter_mismatch', code(r) === 'filter_mismatch', code(r));
  r = evaluate(s, plan(d, { reboot: 'in_window' }));
  check('a reboot rule outside the closed pair → reboot_not_allowed', code(r) === 'reboot_not_allowed', code(r));
  // 0.34: the policy says never; a plan may not ask for the in-window restart under it.
  r = evaluate(s, plan(d, { reboot: 'if_required_in_window' }));
  check('a never-restart policy, a plan asking to restart in its window → reboot_not_allowed', code(r) === 'reboot_not_allowed', code(r));
  const dRb = doc({ reboot: 'if_required_in_window' });
  r = evaluate(state(dRb), plan(dRb, { reboot: 'if_required_in_window' }));
  check('a policy that allows the in-window restart: a plan asking for it is accepted', r.ok, JSON.stringify(r));
  r = evaluate(state(dRb), plan(dRb, { reboot: 'never' }));
  check('…and one asking for less (never) is accepted too', r.ok, JSON.stringify(r));
  for (const bad of [undefined, null, 'always', 'IF_REQUIRED_IN_WINDOW', 1, { rule: 'if_required_in_window' }]) {
    const pb = plan(dRb); pb.params.reboot = bad; if (bad === undefined) delete pb.params.reboot;
    check(`even under that policy, a reboot of ${JSON.stringify(bad)} → reboot_not_allowed`, code(evaluate(state(dRb), pb)) === 'reboot_not_allowed', code(evaluate(state(dRb), pb)));
  }
  check('rebootWithin orders the rules: never ≤ if_required_in_window', C.rebootWithin('never', 'never') && C.rebootWithin('never', 'if_required_in_window') && C.rebootWithin('if_required_in_window', 'if_required_in_window') && !C.rebootWithin('if_required_in_window', 'never') && !C.rebootWithin('sometimes', 'if_required_in_window'));
  check('the policy\'s rule is in its digest: changing it changes the document approved', P.policyDigest(dRb) !== P.policyDigest({ ...dRb, reboot: 'never' }));
  r = evaluate(s, plan(d, { nb: new Date(NOW.getTime() + 6 * 3600_000), hours: 1 }));
  check('a plan that starts after the window closes → outside_window', code(r) === 'outside_window', code(r));
  r = evaluate(s, plan(d, { hours: 8 }));
  check('a plan that runs past the end of the window → outside_window', code(r) === 'outside_window', code(r));
  r = evaluate(s, plan(d, { nb: new Date('2026-11-15T04:00:00Z'), hours: 1 }), { now: new Date('2026-11-15T03:59:00Z') });
  check('a plan on a day the policy does not name (Saturday) → outside_window', code(r) === 'outside_window', code(r));
  r = evaluate(s, plan(d, { nb: new Date(NOW.getTime() - 3600_000), hours: 2 }));
  check('a plan dated in the past → outside_window', code(r) === 'outside_window', code(r));
  const dExp = doc({ expiresAt: iso(NOW.getTime() + 3600_000) });
  r = evaluate(state(dExp), plan(dExp), { now: new Date(NOW.getTime() + 3600_000) });
  check('after the policy\'s expiry → policy_expired', code(r) === 'policy_expired', code(r));
  r = evaluate(state(dExp), plan(dExp, { hours: 2 }));
  check('a plan that would run past the expiry → policy_expired', code(r) === 'policy_expired', code(r));
  r = evaluate(state(d, { revokedAt: iso(NOW), status: 'REVOKED' }), plan(d));
  check('a revoked policy → policy_revoked', code(r) === 'policy_revoked', code(r));
  r = evaluate(state(d, { revokedAt: iso(NOW) }), plan(d));
  check('…even if the record\'s status still says active (revocation wins)', code(r) === 'policy_revoked', code(r));
  r = evaluate(s, plan(d), { digest: sha('another policy') });
  check('the portal names another policy digest → policy_digest_mismatch', code(r) === 'policy_digest_mismatch', code(r));
  const widened = { ...d, rings: [[CANARY], [R1A, R1B, OTHER]] };
  r = evaluate({ ...s, doc: widened }, plan(widened, { ring: 1, computers: [OTHER] }));
  check('a policy document altered after approval (its hash no longer matches) → policy_digest_mismatch', code(r) === 'policy_digest_mismatch', code(r));
  r = evaluate(state(d, { signatureValid: false }), plan(d));
  check('a policy whose signer signature does not verify → policy_signature_invalid', code(r) === 'policy_signature_invalid', code(r));
  r = evaluate(state(d, { approvals: approvals.slice(0, 1) }), plan(d));
  check('a policy with one approval → policy_not_approved', code(r) === 'policy_not_approved', code(r));
  r = evaluate(state(d, { approvals: [approvals[0], { ...approvals[1], userId: AUTHOR.userId }] }), plan(d));
  check('a policy whose second "approval" is its own author → policy_not_approved', code(r) === 'policy_not_approved', code(r));
  r = evaluate(state(d, { approvals: [approvals[0], { ...approvals[1], userId: approvals[0].userId }] }), plan(d));
  check('two approvals by the same person → policy_not_approved', code(r) === 'policy_not_approved', code(r));
  r = evaluate(state(d, { status: 'AWAITING_APPROVAL' }), plan(d));
  check('a policy still awaiting approval → policy_not_active', code(r) === 'policy_not_active', code(r));
  r = evaluate(s, plan(d), { customerSignoff: true });
  check('the business now requires customer sign-off, which the policy lacks → policy_mismatch', code(r) === 'policy_mismatch', code(r));
  r = evaluate(s, plan(d, { requester: { userId: 'user_mallory1', name: 'Mallory' } }));
  check('a plan requested by someone other than the author → requester_mismatch', code(r) === 'requester_mismatch', code(r));
  const spool = plan(d); spool.action = { id: 'windows.service.start', version: 1 };
  check('another catalog action → action_not_in_policy', code(evaluate(s, spool)) === 'action_not_in_policy');
  const hidden = plan(d, { updates: [CU, { ...CU, updateId: '5a1b2c3d-0000-4000-8000-0000000000aa' }] }); hidden.display.updates = [hidden.display.updates[0]];
  check('an update the approvers are not shown → bad_display', code(evaluate(s, hidden)) === 'bad_display');
  r = evaluate(s, plan(d, { ring: 1, computers: [R1A] }));
  check('ring 1 before the canary was signed (skipping it) → ring_out_of_order', code(r) === 'ring_out_of_order', code(r));
  const ringSix = plan(d); ringSix.display.deployment.ring = 2;
  check('a ring the policy does not have → ring_out_of_order', code(evaluate(s, ringSix)) === 'ring_out_of_order');
}

// ── The evaluator: ring order from the ledger, and the canary's evidence ────
// From 0.34 the evidence the gate reads is what each computer SIGNED, with
// the key the policy binds to it. The portal's own copy is relayed too, and
// ignored for the decision.
{
  const d = doc();
  const canaryJob = hex(16);
  const CANARY_PLAN = sha(`plan ${canaryJob}`);
  const signedAt = iso(NOW.getTime() - 2 * 3600_000);
  const ledger = [{ jobId: canaryJob, deploymentId: 'dep_acme_0001', ring: 0, signedAt, notBefore: signedAt, notAfter: iso(NOW.getTime() - 60_000), endpointIds: [CANARY.endpointId], updates: [key(CU)], planSha256: CANARY_PLAN }];
  const s = state(d, { ledger });
  const resultAt = new Date(NOW.getTime() - 90 * 60_000);
  const scanAt = iso(resultAt.getTime() + 30 * 60_000);
  /** What a computer signs about its ring-0 result and its later scan; `who` is whose key signs. */
  const signedRes = (c, over = {}, opt = {}) => signStatement(opt.dev ?? DEV[c.endpointId], 'result', resultStatement({
    jobId: canaryJob, planSha256: CANARY_PLAN, rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256,
    outcome: 'restart_required', completedAt: iso(resultAt), updates: [{ ...id(CU), state: 'restart_required' }], rebootPending: true, ...over,
  }), opt);
  const signedScan = (c, over = {}, opt = {}) => signStatement(opt.dev ?? DEV[c.endpointId], 'scan', scanStatement({
    rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256, scannedAt: scanAt, offered: [], installed: [key(CU)], ...over,
  }), opt);
  // A target as the portal holds it: its own copy of the result and scan, with the computer's signatures inside.
  const gt = (over = {}, { res = signedRes(CANARY), scan = signedScan(CANARY) } = {}) => ({
    endpointId: CANARY.endpointId, status: 'SUCCEEDED', statusReason: null, reconciled: false, reconcileNote: null, resultAt,
    result: { outcome: 'restart_required', updates: [{ ...id(CU), state: 'restart_required' }], ...(res ? { signed: res } : {}) },
    scan: { scannedAt: scanAt, reboot: { pending: false }, updates: [], history: [{ ...id(CU), operation: 'install', result: 'succeeded' }], ...(scan ? { signed: scan } : {}) },
    ...over,
  });
  const ev = (targets, over = {}) => ({ previousJobId: canaryJob, jobStatus: 'SUCCEEDED', targets: targets.map((t) => P.toEvidenceTarget(t, [id(CU)])), ...over });
  const effective = ev([gt()]);
  const ring1 = (over) => plan(d, { ring: 1, computers: [R1A, R1B], ...over });
  let r = evaluate(s, ring1(), { evidence: effective });
  check('ring 1 after the canary was signed and the canary SIGNED a result and a later scan showing every update effective → accepted', r.ok, JSON.stringify(r));
  check('the portal relays the computer\'s signatures untouched', JSON.stringify(effective.targets[0].signedResult) === JSON.stringify(signedRes(CANARY)) && JSON.stringify(effective.targets[0].signedScan) === JSON.stringify(signedScan(CANARY)));
  const back = P.fromEvidenceTarget(effective.targets[0]);
  check('evidence round-trips: the signer reaches "effective" from the reduced scan', P.targetStates([id(CU)], back, 'SUCCEEDED')[0].state === 'effective');
  r = evaluate(s, ring1({ computers: [R1A, R1B, OTHER] }), { evidence: effective });
  check('a widened ring (an extra computer) → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));
  r = evaluate(s, ring1({ computers: [R1A, CANARY] }), { evidence: effective });
  check('the canary slipped into ring 1 → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));
  r = evaluate(s, ring1({ updates: [CU, { ...CU, updateId: '5a1b2c3d-0000-4000-8000-0000000000bb', kb: 'KB5099999' }] }), { evidence: effective });
  check('ring 1 carrying an update the canary never installed → updates_not_proven', code(r) === 'updates_not_proven', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { scan: signedScan(CANARY, { rebootPending: true }) })]) });
  check('the canary signed that it installed but has not restarted (not yet effective) → canary_not_effective', code(r) === 'canary_not_effective', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { scan: signedScan(CANARY, { scannedAt: iso(resultAt.getTime() - 60_000), installed: [] }) })]) });
  check('only a signed scan from before the install (proves nothing) → canary_not_effective', code(r) === 'canary_not_effective', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { outcome: 'failed', updates: [{ ...id(CU), state: 'failed', hresult: '0x80240022' }] }) })]) });
  check('the canary signed a failure (over a threshold of 0) → gate_not_passed', code(r) === 'gate_not_passed', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { outcome: 'uncertain', reason: 'interrupted', updates: undefined }) })]) });
  check('the canary signed "uncertain" and nobody reconciled it → gate_not_passed', code(r) === 'gate_not_passed' && /Reconcile/.test(r.message), JSON.stringify(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({ status: 'DISPATCHED', result: null })]) });
  check('the canary has not answered (no signed result), whatever the job status claims → result_signature_missing', code(r) === 'result_signature_missing', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt()], { previousJobId: hex(16) }) });
  check('evidence about some other plan → evidence_mismatch', code(r) === 'evidence_mismatch', code(r));
  r = evaluate(s, ring1(), { evidence: ev([]) });
  check('evidence that leaves the canary out → evidence_mismatch', code(r) === 'evidence_mismatch', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt(), gt({ endpointId: R1A.endpointId })]) });
  check('evidence naming a computer that was not in the ring → evidence_mismatch', code(r) === 'evidence_mismatch', code(r));
  r = evaluate(s, ring1());
  check('no evidence at all → evidence_mismatch', code(r) === 'evidence_mismatch', code(r));
  const dSoak = doc({ soakHours: 24 });
  const sSoak = state(dSoak, { ledger });
  r = evaluate(sSoak, plan(dSoak, { ring: 1, computers: [R1A, R1B] }), { evidence: effective });
  check('the soak time has not passed since the canary\'s SIGNED completion time → gate_not_passed', code(r) === 'gate_not_passed' && /Soaking/.test(r.message), JSON.stringify(r));
  r = evaluate(sSoak, plan(dSoak, { ring: 1, computers: [R1A, R1B] }), { evidence: ev([gt({ resultAt: new Date(NOW.getTime() - 30 * 3600_000) })]) });
  check('…and the portal backdating its copy of the result time does not shorten the soak', code(r) === 'gate_not_passed' && /Soaking/.test(r.message), JSON.stringify(r));

  // ── 0.34: a compromised portal forging the canary ─────────────────────────
  const forger = deviceKey();
  // Forged: the portal writes a whole canary success and signs it with a key of its own.
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, {}, { dev: forger }), scan: signedScan(CANARY, {}, { dev: forger }) })]) });
  check('FORGED: a canary success signed by the portal\'s own key → result_wrong_device', code(r) === 'result_wrong_device', code(r));
  // Forged: …and claims, in the envelope, to be the canary's key.
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, {}, { dev: forger, claimKey: CANARY.resultKey }) })]) });
  check('FORGED: a canary success signed by another key but naming the canary\'s → result_signature_invalid', code(r) === 'result_signature_invalid', code(r));
  // Forged: a genuine signature with the statement edited (failed → succeeded).
  const genuineFail = signedRes(CANARY, { outcome: 'failed', updates: [{ ...id(CU), state: 'failed' }] });
  const edited = { ...genuineFail, statement: Buffer.from(JSON.stringify(resultStatement({ jobId: canaryJob, planSha256: CANARY_PLAN, rustdeskId: CANARY.rustdeskId, deviceSecretSha256: CANARY.deviceSecretSha256, outcome: 'restart_required', completedAt: iso(resultAt), updates: [{ ...id(CU), state: 'restart_required' }], rebootPending: true }))).toString('base64') };
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: edited })]) });
  check('FORGED: the canary\'s genuine failure, edited into a success → result_signature_invalid', code(r) === 'result_signature_invalid', code(r));
  // Forged: the portal's copy says effective; the canary's signed scan says the update is still offered.
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { scan: signedScan(CANARY, { offered: [key(CU)], installed: [] }) })]) });
  check('FORGED: the portal\'s copy of the scan shows effective, the canary signed "still offered" → the signer believes the canary (gate_not_passed)', code(r) === 'gate_not_passed' && /failed/.test(r.message), JSON.stringify(r));
  // Missing: the portal relays its own copy only.
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: null })]) });
  check('MISSING: a canary success with no signed result (a pre-0.34 agent, or the portal\'s word) → result_signature_missing', code(r) === 'result_signature_missing', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { scan: null })]) });
  check('MISSING: a signed result but no signed scan, so nothing shows the canary effective → result_signature_missing', code(r) === 'result_signature_missing', code(r));
  // Replayed: a genuine canary success, from an earlier canary run (another job).
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { jobId: hex(16) }) })]) });
  check('REPLAYED: the canary\'s genuine success from another job → result_wrong_plan', code(r) === 'result_wrong_plan', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { planSha256: sha('another plan under the same job id') }) })]) });
  check('CROSS-PLAN: a genuine result naming other plan bytes → result_wrong_plan', code(r) === 'result_wrong_plan', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { completedAt: iso(Date.parse(signedAt) - 3600_000) }) })]) });
  check('STALE: a genuine result dated before its plan\'s window opened → result_stale', code(r) === 'result_stale', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { completedAt: iso(NOW.getTime() + 3600_000) }) })]) });
  check('STALE: a result dated in the future → result_stale', code(r) === 'result_stale', code(r));
  const later = new Date(NOW.getTime() + 7 * 86_400_000); // next Friday's window
  const sLater = state(doc({ expiresAt: iso(NOW.getTime() + 30 * 86_400_000) }), { ledger });
  r = evaluate(sLater, plan(sLater.doc, { ring: 1, computers: [R1A, R1B], nb: later }), { evidence: ev([gt()]), now: later, digest: sLater.digest });
  check('STALE: a week later, the canary\'s latest signed scan is over 36 hours old → result_stale', code(r) === 'result_stale' && /36 hours/.test(r.message), JSON.stringify(r));
  // Cross-device: R1A's genuine, valid signature relayed as the canary's.
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, {}, { dev: DEV[R1A.endpointId] }) })]) });
  check('CROSS-DEVICE: another computer\'s genuine signature relayed as the canary\'s → result_wrong_device', code(r) === 'result_wrong_device', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: signedRes(CANARY, { rustdeskId: R1A.rustdeskId, deviceSecretSha256: R1A.deviceSecretSha256 }) })]) });
  check('CROSS-DEVICE: signed by the canary\'s key but naming another enrolled identity → result_wrong_device', code(r) === 'result_wrong_device', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { scan: signedScan(CANARY, {}, { prefix: 'rem0te-device-result-v1\n' }) })]) });
  check('a scan signature made over the result domain (a result passed off as a scan) → result_signature_invalid', code(r) === 'result_signature_invalid', code(r));
  r = evaluate(s, ring1(), { evidence: ev([gt({}, { res: { schema: 'rem0te-device-signed/1', key: CANARY.resultKey, statement: 'e30=', sig: 'x' } })]) });
  check('a malformed signature envelope → result_signature_invalid', code(r) === 'result_signature_invalid', code(r));
  // A policy approved before 0.34: no key for the canary, nothing to verify against.
  const dOld = doc({ rings: [[{ ...CANARY, resultKey: undefined }], [R1A, R1B]] });
  delete dOld.rings[0][0].resultKey;
  const sOld = state(dOld, { ledger });
  r = evaluate(sOld, plan(dOld, { ring: 1, computers: [R1A, R1B] }), { evidence: effective, digest: sOld.digest });
  check('a policy approved before 0.34 (no key for the canary): fail closed → result_key_not_pinned', code(r) === 'result_key_not_pinned', code(r));

  // ── Later rings: a computer's missing signature can only count against the ring ──
  {
    const ring1Job = hex(16), R1_PLAN = sha(`plan ${ring1Job}`);
    const d3 = doc({ rings: [[CANARY], [R1A, R1B], [OTHER]], failureThreshold: 0 });
    const l3 = [...ledger, { jobId: ring1Job, deploymentId: 'dep_acme_0001', ring: 1, signedAt, notBefore: signedAt, notAfter: iso(NOW.getTime() - 60_000), endpointIds: [R1A.endpointId, R1B.endpointId], updates: [key(CU)], planSha256: R1_PLAN }];
    const s3 = state(d3, { ledger: l3 });
    const r1t = (c, over = {}, res) => ({
      endpointId: c.endpointId, status: 'SUCCEEDED', statusReason: null, reconciled: false, reconcileNote: null, resultAt,
      result: { outcome: 'succeeded', updates: [{ ...id(CU), state: 'installed' }], ...(res === null ? {} : { signed: res ?? signStatement(DEV[c.endpointId], 'result', resultStatement({ jobId: ring1Job, planSha256: R1_PLAN, rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256, outcome: 'succeeded', completedAt: iso(resultAt), updates: [{ ...id(CU), state: 'installed' }] })) }) },
      scan: null, ...over,
    });
    const ev3 = (targets) => ({ previousJobId: ring1Job, jobStatus: 'SUCCEEDED', targets: targets.map((t) => P.toEvidenceTarget(t, [id(CU)])) });
    const ring2 = () => plan(d3, { ring: 2, computers: [OTHER] });
    r = evaluate(s3, ring2(), { evidence: ev3([r1t(R1A), r1t(R1B)]) });
    check('ring 2 after both ring-1 computers signed success → accepted (no scan needed after the canary)', r.ok, JSON.stringify(r));
    r = evaluate(s3, ring2(), { evidence: ev3([r1t(R1A), r1t(R1B, {}, null)]) });
    check('a ring-1 computer the portal reports succeeded, with no signature → result_signature_missing', code(r) === 'result_signature_missing', code(r));
    r = evaluate(s3, ring2(), { evidence: ev3([r1t(R1A), r1t(R1B, { status: 'CANCELED', result: null }, null)]) });
    check('a ring-1 computer the portal calls canceled, with no signature, counts as FAILED (a hidden failure looks the same) → gate_not_passed', code(r) === 'gate_not_passed' && /2|1 device/.test(r.message), JSON.stringify(r));
    r = evaluate(s3, ring2(), { evidence: ev3([r1t(R1A), r1t(R1B, { status: 'DISPATCHED', result: null }, null)]) });
    check('a ring-1 computer that has not answered → the gate waits (gate_not_passed, in progress)', code(r) === 'gate_not_passed' && /not answered/.test(r.message), JSON.stringify(r));
    r = evaluate(s3, ring2(), { evidence: ev3([r1t(R1A), r1t(R1B, {}, signStatement(DEV[R1A.endpointId], 'result', resultStatement({ jobId: ring1Job, planSha256: R1_PLAN, rustdeskId: R1A.rustdeskId, deviceSecretSha256: R1A.deviceSecretSha256, outcome: 'succeeded', completedAt: iso(resultAt) })))]) });
    check('R1A\'s genuine success relayed a second time, as R1B\'s → result_wrong_device', code(r) === 'result_wrong_device', code(r));
    const d3last = doc({ rings: [[CANARY], [R1A, R1B], [{ ...OTHER, resultKey: undefined }]] });
    delete d3last.rings[2][0].resultKey;
    check('the last ring may hold a computer without a result key: its results open nothing', P.validatePolicyDoc(d3last, NOW).ok);
    const d3mid = doc({ rings: [[CANARY], [{ ...R1A }, R1B], [OTHER]] });
    delete d3mid.rings[1][0].resultKey;
    const vm = P.validatePolicyDoc(d3mid, NOW);
    check('a ring-1 computer without a result key in a three-ring policy → result_key_missing (fail closed)', !vm.ok && vm.reason === 'result_key_missing' && /R1A/.test(vm.message), JSON.stringify(vm));
    const dc = doc({ rings: [[{ ...CANARY }], [R1A, R1B]] });
    delete dc.rings[0][0].resultKey;
    const vc = P.validatePolicyDoc(dc, NOW);
    check('a canary without a result key → result_key_missing', !vc.ok && vc.reason === 'result_key_missing', JSON.stringify(vc));
    check('a one-ring policy (a canary only) needs no key: nothing follows it', P.validatePolicyDoc(doc({ rings: [[{ ...CANARY, resultKey: undefined }].map((c) => { delete c.resultKey; return c; })] }), NOW).ok);
  }

  r = evaluate(state(d, { ledger: [...ledger, { ...ledger[0], jobId: hex(16), ring: 1, endpointIds: [R1A.endpointId, R1B.endpointId] }] }), plan(d), {});
  check('the canary again, after ring 1 was signed → ring_out_of_order', code(r) === 'ring_out_of_order', code(r));
  const open = [{ ...ledger[0], notAfter: iso(NOW.getTime() + 3600_000) }];
  r = evaluate(state(d, { ledger: open }), plan(d));
  check('the same ring again while its signed plan is still open → ring_already_signed', code(r) === 'ring_already_signed', code(r));
  const thrice = [0, 1, 2].map(() => ({ ...ledger[0], jobId: hex(16) }));
  r = evaluate(state(d, { ledger: thrice }), plan(d));
  check(`a ring signed ${P.MAX_RING_ATTEMPTS} times already → ring_retry_limit`, code(r) === 'ring_retry_limit', code(r));
  r = evaluate(state(d), plan(d), { evidence: effective });
  check('a canary plan that carries evidence → bad_evidence', code(r) === 'bad_evidence', code(r));
  const other = plan(d, { ring: 1, computers: [R1A], dep: 'dep_other_0001' });
  r = evaluate(s, other, { evidence: effective });
  check('ring 1 of a deployment whose canary was never signed (another deployment\'s canary does not count) → ring_out_of_order', code(r) === 'ring_out_of_order', code(r));

  // The verifier itself.
  const o = DR.openDeviceStatement('result', signedRes(CANARY), CANARY.resultKey);
  check('openDeviceStatement opens a genuine result under the trusted key', o.ok && o.statement.jobId === canaryJob);
  check('…and refuses it under any other computer\'s key', DR.openDeviceStatement('result', signedRes(CANARY), R1A.resultKey).code === 'result_wrong_device');
  check('…and never opens a scan as a result', !DR.openDeviceStatement('result', signedScan(CANARY), CANARY.resultKey).ok);
  check('a fingerprint is 16 hex in fours', /^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/.test(DR.resultKeyFingerprint(CANARY.resultKey)));
  check('selfSignedScanKey learns a key only from a scan naming that identity',
    DR.selfSignedScanKey(signedScan(CANARY), CANARY) === CANARY.resultKey && DR.selfSignedScanKey(signedScan(CANARY), R1A) === null && DR.selfSignedScanKey(signedRes(CANARY), CANARY) === null);
}

// ── The ring gate, as the portal and signer share it ────────────────────────
{
  const g = (targets, over = {}) => P.evaluateRingGate({ ring: 1, jobStatus: 'SUCCEEDED', targets, updates: [id(CU)], failureThreshold: 1, soakHours: 0, ...over }, NOW);
  const ok = { endpointId: 'a', status: 'SUCCEEDED', statusReason: null, reconciled: false, reconcileNote: null, resultAt: new Date(NOW - 3600_000), result: { outcome: 'succeeded', updates: [{ ...id(CU), state: 'installed' }] }, scan: null };
  const bad = { ...ok, endpointId: 'b', status: 'FAILED', result: { outcome: 'failed', updates: [{ ...id(CU), state: 'failed' }] } };
  check('one failure within a threshold of one passes', g([ok, bad]).ok);
  check('two failures over a threshold of one → too_many_failures', g([ok, bad, { ...bad, endpointId: 'c' }]).reason === 'too_many_failures');
  check('a reconciled uncertain computer still counts as failed', g([ok, { ...bad, endpointId: 'c', status: 'UNKNOWN', reconciled: true }, { ...bad, endpointId: 'd' }]).reason === 'too_many_failures');
  check('a ring every computer of which was canceled → ring_not_run', g([{ ...ok, status: 'CANCELED' }]).reason === 'ring_not_run');
  check('a job awaiting approval → in_progress', g([ok], { jobStatus: 'AWAITING_APPROVAL' }).reason === 'in_progress');
}

// ── The signer's policy records ─────────────────────────────────────────────
{
  const { privateKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const k = core.loadSigningKey(pem);
  const pub = createPublicKey(k.key);
  const member = (userId, name, approve = ['*'], customer = []) => ({ userId, name, credentialId: hex(8), publicKey: hex(16), counter: 0, approve, customer, addedAt: iso(NOW) });
  const olivia = member('user_olivia01', 'Olivia'), quinn = member('user_quinn001', 'Quinn'), author = member(AUTHOR.userId, 'Owen'), birchOnly = member('user_birch001', 'Bea', ['biz_birch_0001']);
  const business = { default: { customerSignoff: false }, businesses: {} };
  const fresh = (d = doc()) => {
    const { doc: dd, digest } = core.admitPolicy(d, NOW);
    return { policyId: dd.policyId, status: 'AWAITING_APPROVAL', doc: dd, digest, decisions: [], signature: null, kid: null, revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: iso(NOW), updatedAt: iso(NOW) };
  };
  const refused = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };

  check('admitPolicy refuses an expiry more than 90 days out', refused(() => core.admitPolicy(doc({ expiresAt: iso(NOW.getTime() + 91 * 86_400_000) }), NOW)) === 'expiry_too_far');
  check('admitPolicy refuses an expiry in the past', refused(() => core.admitPolicy(doc({ expiresAt: iso(NOW.getTime() - 1000) }), NOW)) === 'policy_expired');
  check('admitPolicy refuses a canary ring of two computers', refused(() => core.admitPolicy(doc({ rings: [[CANARY, R1A]] }), NOW)) === 'bad_rings');
  check('admitPolicy refuses a computer in two rings', refused(() => core.admitPolicy(doc({ rings: [[CANARY], [CANARY, R1A]] }), NOW)) === 'bad_rings');
  // 0.42: drivers and definition updates may be named; upgrades, feature packs, service packs and tools never.
  check('admitPolicy accepts drivers and definition updates (0.42)', refused(() => core.admitPolicy(doc({ allow: { classifications: ['ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0', 'e0789628-ce08-4437-be74-2495b842f43b'] } }), NOW)) === null);
  check('admitPolicy accepts all six installable classes at once', refused(() => core.admitPolicy(doc({ allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4', '28bc880e-0592-4cbf-8f95-c79b17911d5f', 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83', 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0', 'e0789628-ce08-4437-be74-2495b842f43b'] } }), NOW)) === null);
  for (const [name, g] of [['an upgrade', '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'], ['a feature pack', 'b54e7d24-7add-428f-8b75-90a396fa584f'], ['a service pack', '68c5b0a3-d1a6-4553-ae49-01d3a7827828'], ['a tools', 'b4832bd8-e735-4761-8daf-37f882276dab']]) {
    check(`admitPolicy refuses ${name} classification`, refused(() => core.admitPolicy(doc({ allow: { classifications: [g] } }), NOW)) === 'invalid_policy');
  }
  check('admitPolicy refuses an unknown timezone', refused(() => core.admitPolicy(doc({ window: { days: ['sat'], start: '22:00', end: '04:00', timezone: 'Mars/Olympus_Mons' } }), NOW)) === 'invalid_policy');
  check('admitPolicy refuses a reboot rule outside the closed pair', refused(() => core.admitPolicy(doc({ reboot: 'in_window' }), NOW)) === 'invalid_policy' && refused(() => core.admitPolicy(doc({ reboot: 'always' }), NOW)) === 'invalid_policy');
  check('admitPolicy accepts the in-window restart rule (0.34)', refused(() => core.admitPolicy(doc({ reboot: 'if_required_in_window' }), NOW)) === null);
  check('admitPolicy refuses a window that never opens before expiry', refused(() => core.admitPolicy(doc({ window: { days: ['sat'], start: '22:00', end: '23:00', timezone: 'UTC' }, expiresAt: iso(NOW.getTime() + 3600_000) }), NOW)) === 'window_never_opens');
  check('admitPolicy refuses a field it does not know', refused(() => core.admitPolicy({ ...doc(), extraComputers: [OTHER] }, NOW)) === 'invalid_policy');

  let r = fresh();
  check('the author cannot approve their own policy', refused(() => core.recordPolicyDecision(r, author, 'approver', 'approve', NOW, false)) === 'requester_cannot_approve');
  check('an approver for another business cannot approve it', refused(() => core.recordPolicyDecision(r, birchOnly, 'approver', 'approve', NOW, false)) === 'not_authorized');
  check('a disabled roster member cannot approve it', refused(() => core.recordPolicyDecision(r, { ...quinn, disabled: true }, 'approver', 'approve', NOW, false)) === 'not_authorized');
  check('one approval is not the quorum', core.recordPolicyDecision(r, olivia, 'approver', 'approve', NOW, false) === 'AWAITING_APPROVAL');
  check('the same person twice is refused', refused(() => core.recordPolicyDecision(r, olivia, 'approver', 'approve', NOW, false)) === 'already_decided');
  check('a second approver makes the quorum', core.recordPolicyDecision(r, quinn, 'approver', 'approve', NOW, false) === 'ACTIVE');
  core.signPolicy(r, k, NOW);
  check('the signer\'s signature over the approved policy verifies', r.status === 'ACTIVE' && core.verifyPolicy(r, pub));
  const tampered = { ...r, doc: { ...r.doc, rings: [[CANARY], [R1A, R1B, OTHER]] } };
  check('a policy file edited on disk to add a computer no longer verifies', !core.verifyPolicy(tampered, pub));
  const forgedApproval = { ...r, decisions: [...r.decisions.slice(0, 1)] };
  check('a policy file edited on disk to drop an approval no longer verifies', !core.verifyPolicy(forgedApproval, pub));
  const notMine = generateKeyPairSync('ed25519').publicKey;
  check('the signature does not verify under another key', !core.verifyPolicy(r, notMine));

  const cs = fresh();
  core.recordPolicyDecision(cs, olivia, 'approver', 'approve', NOW, true);
  check('with customer sign-off required, two approvers are not enough', core.recordPolicyDecision(cs, quinn, 'approver', 'approve', NOW, true) === 'AWAITING_APPROVAL');
  check('…and a customer\'s sign-off completes it', core.recordPolicyDecision(cs, member('user_cust0001', 'Cara', [], [BIZ]), 'customer', 'approve', NOW, true) === 'ACTIVE');

  const rej = fresh();
  core.recordPolicyDecision(rej, olivia, 'approver', 'reject', NOW, false);
  check('a rejection is final', rej.status === 'REJECTED' && refused(() => core.recordPolicyDecision(rej, quinn, 'approver', 'approve', NOW, false)) === 'not_awaiting');
  const old = fresh();
  check('a proposal nobody approved within 7 days lapses', core.effectivePolicyStatus(old, new Date(NOW.getTime() + 8 * 86_400_000)) === 'EXPIRED'
    && refused(() => core.recordPolicyDecision(old, olivia, 'approver', 'approve', new Date(NOW.getTime() + 8 * 86_400_000), false)) === 'not_awaiting');
  check('an approved policy expires on its own date', core.effectivePolicyStatus(r, new Date(Date.parse(r.doc.expiresAt))) === 'EXPIRED');
  check('a revoked policy is revoked whatever else its record says', core.effectivePolicyStatus({ ...r, revokedAt: iso(NOW) }, NOW) === 'REVOKED');

  // Signing a plan under it, as the internal route does.
  const d = r.doc;
  const p0 = plan(d);
  const { job, entry } = core.signUnderPolicy(r, { plan: p0, policyDigest: r.digest, evidence: null }, k, business, NOW);
  const env = job.envelope;
  const bytes = Buffer.from(env.plan, 'base64');
  const signedPlan = JSON.parse(bytes.toString('utf8'));
  check('a canary inside the policy is signed at once, without a further approval', job.status === 'SIGNED' && verify(null, Buffer.concat([Buffer.from(PLAN_SIGNING_PREFIX), bytes]), pub, Buffer.from(env.sig, 'base64')));
  check('its approvers are the policy\'s two approvers, and not its requester (as the agent checks)',
    signedPlan.approvers.length === 2 && signedPlan.approvers.every((a) => a.role === 'approver' && a.userId !== signedPlan.requestedBy.userId) && new Set(signedPlan.approvers.map((a) => a.userId)).size === 2);
  check('the ledger records it', r.ledger.length === 1 && entry.jobId === p0.jobId && entry.ring === 0 && entry.endpointIds[0] === CANARY.endpointId);
  check('the same ring again while it is open → ring_already_signed', refused(() => core.signUnderPolicy(r, { plan: plan(d), policyDigest: r.digest }, k, business, NOW)) === 'ring_already_signed');
  check('a plan the agent would refuse anyway (risk understated) is refused before the policy is consulted',
    refused(() => { const x = plan(d); x.policy = { risk: 'low', approvalsRequired: 1, customerSignoff: false }; core.signUnderPolicy(r, { plan: x, policyDigest: r.digest }, k, business, NOW); }) === 'risk_mismatch');
  check('malformed evidence is refused, not ignored', refused(() => core.signUnderPolicy(r, { plan: plan(d, { ring: 1, computers: [R1A] }), policyDigest: r.digest, evidence: { previousJobId: 'x' } }, k, business, NOW)) === 'bad_evidence');
  check('a tampered policy file signs nothing → policy_signature_invalid', refused(() => core.signUnderPolicy({ ...tampered, ledger: [] }, { plan: plan(tampered.doc, { ring: 1, computers: [OTHER] }), policyDigest: tampered.digest }, k, business, NOW)) === 'policy_signature_invalid');
  check('a revoked policy signs nothing → policy_revoked', refused(() => core.signUnderPolicy({ ...r, ledger: [], revokedAt: iso(NOW) }, { plan: plan(d, { dep: 'dep_acme_0002' }), policyDigest: r.digest }, k, business, NOW)) === 'policy_revoked');

  // 0.34: result keys pinned by the signer.
  check('the ledger records the sha256 of the signed plan bytes', entry.planSha256 === sha(bytes));
  const pinsNone = () => null;
  const made = core.newPins(r, pinsNone, NOW);
  check('an approved policy pins every computer that has a key and no pin yet', made.length === d.rings.flat().length && made.every((m) => m.policyId === r.policyId && m.identity === core.deviceIdentity(d.rings.flat().find((c) => c.endpointId === m.endpointId))));
  const pinned = new Map(made.map((m) => [m.identity, m]));
  check('…and none once they are pinned', core.newPins(r, (i) => pinned.get(i) ?? null, NOW).length === 0);
  const otherKey = { ...made[0], resultKey: deviceKey().key };
  const pinsChanged = (i) => (i === made[0].identity ? otherKey : pinned.get(i) ?? null);
  check('a plan under a policy whose key for a computer is not the pinned one → device_key_changed',
    refused(() => core.signUnderPolicy(r, { plan: plan(d, { dep: 'dep_acme_0003' }), policyDigest: r.digest }, k, business, NOW, pinsChanged)) === 'device_key_changed');
  check('a re-enrolled computer is another identity, so another pin', core.deviceIdentity({ ...CANARY, deviceSecretSha256: sha('re-enrolled') }) !== core.deviceIdentity(CANARY));
}

// ── 0.62: staging — all at once, and the canary kept for old documents ──────
{
  const { privateKey } = generateKeyPairSync('ed25519');
  const k = core.loadSigningKey(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const business = { default: { customerSignoff: false }, businesses: {} };
  const refused = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };
  // Computers with no result key (an agent older than 0.34): fine anywhere when nothing is gated.
  const keyless = (c) => { const { resultKey, ...rest } = c; return rest; };
  const A = keyless(pc('ALL_A')), B = keyless(pc('ALL_B')), Cc = keyless(pc('ALL_C'));
  const dNone = doc({ staging: 'none', rings: [[A, B], [Cc]] });

  check('stagingOf: absent is canary (every document before 0.62)', P.stagingOf(doc()) === 'canary' && P.stagingOf({}) === 'canary');
  check('stagingOf: none and canary are themselves', P.stagingOf({ staging: 'none' }) === 'none' && P.stagingOf({ staging: 'canary' }) === 'canary');
  for (const bad of ['None', 'all', '', null, 0, true, ['none'], { kind: 'none' }]) {
    check(`stagingOf: ${JSON.stringify(bad)} is unknown (null), never read as either`, P.stagingOf({ staging: bad }) === null);
  }
  check('an old document without staging keeps its digest (no field is added to it)', P.policyDigest(doc({ policyId: 'a'.repeat(32), createdAt: iso(NOW), expiresAt: iso(NOW.getTime() + 86_400_000) })) === P.policyDigest(JSON.parse(JSON.stringify(doc({ policyId: 'a'.repeat(32), createdAt: iso(NOW), expiresAt: iso(NOW.getTime() + 86_400_000) })))) && !('staging' in doc()));

  // Admission.
  check('admitPolicy accepts all at once with two computers in ring 0 and no result keys', refused(() => core.admitPolicy(dNone, NOW)) === null, String(refused(() => core.admitPolicy(dNone, NOW))));
  check('admitPolicy accepts a single ring of 25 all at once', refused(() => core.admitPolicy(doc({ staging: 'none', rings: [Array.from({ length: 25 }, (_, i) => keyless(pc(`BULK${i}`)))] }), NOW)) === null);
  check('…but no ring of 26, even all at once (MAX_RING_TARGETS holds)', refused(() => core.admitPolicy(doc({ staging: 'none', rings: [Array.from({ length: 26 }, (_, i) => keyless(pc(`BIG${i}`)))] }), NOW)) === 'invalid_policy');
  for (const bad of ['None', 'all', 'gated', '', null, 1]) {
    check(`admitPolicy refuses staging ${JSON.stringify(bad)} (fail closed)`, ['invalid_policy', 'staging_unknown'].includes(refused(() => core.admitPolicy(doc({ staging: bad }), NOW))));
  }
  check('validatePolicyDoc refuses an unknown staging that got past the schema → staging_unknown', P.validatePolicyDoc({ ...doc(), staging: 'sometimes' }, NOW).reason === 'staging_unknown');
  check('an old document (no staging) still needs a one-computer canary', refused(() => core.admitPolicy(doc({ rings: [[CANARY, R1A]] }), NOW)) === 'bad_rings');
  check('…and an explicit canary document too', refused(() => core.admitPolicy(doc({ staging: 'canary', rings: [[CANARY, R1A]] }), NOW)) === 'bad_rings');
  check('…and still needs a result key on every gating computer (§38)', refused(() => core.admitPolicy(doc({ rings: [[keyless(CANARY)], [R1A]] }), NOW)) === 'result_key_missing');
  check('a computer in two rings is refused all at once too', refused(() => core.admitPolicy(doc({ staging: 'none', rings: [[A], [A, B]] }), NOW)) === 'bad_rings');

  // Deciding plans: every ring of an all-at-once document is signed on its own, in any order, with no evidence.
  const s = state(dNone);
  const p1 = plan(dNone, { ring: 1, computers: [Cc] });
  let r = evaluate(s, p1);
  check('all at once: ring 1 is signed before ring 0, with no evidence (not gated)', r.ok, JSON.stringify(r));
  r = evaluate(s, plan(dNone, { ring: 0, computers: [A, B] }));
  check('all at once: ring 0 may name two computers', r.ok, JSON.stringify(r));
  const signedAt = iso(NOW);
  const r1entry = { jobId: p1.jobId, deploymentId: 'dep_acme_0001', ring: 1, signedAt, notBefore: signedAt, notAfter: iso(NOW.getTime() + 3 * 3600_000), endpointIds: [Cc.endpointId], updates: [key(CU)] };
  r = evaluate(state(dNone, { ledger: [r1entry] }), plan(dNone, { ring: 0, computers: [A, B] }));
  check('all at once: ring 0 after ring 1 was signed is not "out of order"', r.ok, JSON.stringify(r));
  r = evaluate(state(dNone, { ledger: [r1entry] }), plan(dNone, { ring: 0, computers: [A, B], updates: [CU, { ...NET, className: 'Security Updates' }].slice(0, 1) }));
  check('all at once: ring 0 needs no subset of ring 1\'s updates either', r.ok, JSON.stringify(r));
  r = evaluate(state(dNone, { ledger: [r1entry] }), plan(dNone, { ring: 1, computers: [Cc] }));
  check('all at once: the same ring again while its window is open → ring_already_signed', code(r) === 'ring_already_signed', code(r));
  const closed = (n) => Array.from({ length: n }, () => ({ ...r1entry, jobId: hex(16), notAfter: iso(NOW.getTime() - 60_000) }));
  r = evaluate(state(dNone, { ledger: closed(3) }), plan(dNone, { ring: 1, computers: [Cc] }));
  check('all at once: a ring signed three times → ring_retry_limit', code(r) === 'ring_retry_limit', code(r));
  r = evaluate(s, plan(dNone, { ring: 1, computers: [A] }));
  check('all at once: a computer of another ring → computer_not_in_policy (rings still bind)', code(r) === 'computer_not_in_policy', code(r));
  r = evaluate(s, plan(dNone, { ring: 0, computers: [OTHER] }));
  check('all at once: a computer outside the policy → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));
  r = evaluate(s, p1, { evidence: { previousJobId: hex(16), jobStatus: 'COMPLETED', targets: [] } });
  check('all at once: a plan carrying evidence → bad_evidence (nothing is gated, so nothing is relayed)', code(r) === 'bad_evidence', code(r));
  r = evaluate(s, plan(dNone, { ring: 1, computers: [Cc], nb: new Date(NOW.getTime() + 6 * 3600_000), hours: 1 }));
  check('all at once: still only inside the window → outside_window', code(r) === 'outside_window', code(r));
  r = evaluate(s, plan(dNone, { ring: 1, computers: [Cc], updates: [NET] }));
  check('all at once: still only the policy\'s classes → class_not_allowed', code(r) === 'class_not_allowed', code(r));
  r = evaluate(s, plan(dNone, { ring: 1, computers: [Cc], reboot: 'if_required_in_window' }));
  check('all at once: still never more restart than the policy allows → reboot_not_allowed', code(r) === 'reboot_not_allowed', code(r));
  r = evaluate(state(dNone, { revokedAt: iso(NOW) }), p1);
  check('all at once: a revoked policy still signs nothing', code(r) === 'policy_revoked', code(r));

  // The old document (no staging field) behaves exactly as before: ring 1 waits for the canary.
  const dOld = doc();
  r = evaluate(state(dOld), plan(dOld, { ring: 1, computers: [R1A, R1B] }));
  check('an old document with no staging still gates: ring 1 before the canary → ring_out_of_order', code(r) === 'ring_out_of_order', code(r));
  r = evaluate(state(dOld), plan(dOld, { ring: 0, computers: [CANARY, R1A] }));
  check('…and ring 0 is still the canary alone', code(r) === 'computer_not_in_policy', code(r));
  const dCan = doc({ staging: 'canary' });
  r = evaluate(state(dCan), plan(dCan, { ring: 1, computers: [R1A, R1B] }));
  check('an explicit canary document gates the same way', code(r) === 'ring_out_of_order', code(r));

  // Forged staging: the field is in the approved document's digest and the signer's signature.
  check('staging is in the digest: none and canary are different documents', P.policyDigest(dNone) !== P.policyDigest({ ...dNone, staging: 'canary' }) && P.policyDigest(dOld) !== P.policyDigest({ ...dOld, staging: 'none' }));
  const forged = { ...dOld, staging: 'none' };
  r = evaluate({ ...state(dOld), doc: forged }, plan(forged, { ring: 1, computers: [R1A, R1B] }));
  check('a canary document whose stored copy is edited to staging none → policy_digest_mismatch (not ungated)', code(r) === 'policy_digest_mismatch', code(r));
  r = evaluate(state(dOld), plan(dOld, { ring: 1, computers: [R1A, R1B] }), { digest: P.policyDigest(forged) });
  check('a portal naming the forged document\'s digest → policy_digest_mismatch', code(r) === 'policy_digest_mismatch', code(r));
  r = evaluate({ ...state(forged), signatureValid: false }, plan(forged, { ring: 1, computers: [R1A, R1B] }));
  check('a forged document re-hashed to match still fails the signer\'s signature → policy_signature_invalid', code(r) === 'policy_signature_invalid', code(r));
  // On the signer's own record: approve a canary policy, then edit its file to staging none.
  const { doc: admitted, digest } = core.admitPolicy(doc(), NOW);
  const rec = { policyId: admitted.policyId, status: 'AWAITING_APPROVAL', doc: admitted, digest, decisions: [], signature: null, kid: null, revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: iso(NOW), updatedAt: iso(NOW) };
  const m = (userId, name) => ({ userId, name, credentialId: hex(8), publicKey: hex(16), counter: 0, approve: ['*'], customer: [], addedAt: iso(NOW) });
  core.recordPolicyDecision(rec, m('user_olivia01', 'Olivia'), 'approver', 'approve', NOW, false);
  core.recordPolicyDecision(rec, m('user_quinn001', 'Quinn'), 'approver', 'approve', NOW, false);
  core.signPolicy(rec, k, NOW);
  const pub = createPublicKey(k.key);
  check('the approved canary policy verifies', core.verifyPolicy(rec, pub));
  const edited = { ...rec, doc: { ...rec.doc, staging: 'none' }, digest: P.policyDigest({ ...rec.doc, staging: 'none' }), ledger: [] };
  check('its file edited to staging none no longer verifies', !core.verifyPolicy(edited, pub));
  check('…and signs no ungated ring → policy_signature_invalid',
    refused(() => core.signUnderPolicy(edited, { plan: plan(edited.doc, { ring: 1, computers: [R1A, R1B] }), policyDigest: edited.digest }, k, business, NOW)) === 'policy_signature_invalid');
  const unknown = { ...rec, doc: { ...rec.doc, staging: 'later' }, ledger: [] };
  check('a stored document with an unknown staging signs nothing',
    ['policy_signature_invalid', 'policy_digest_mismatch', 'staging_unknown'].includes(refused(() => core.signUnderPolicy(unknown, { plan: plan(unknown.doc, { ring: 1, computers: [R1A, R1B] }), policyDigest: rec.digest }, k, business, NOW))));
  // Even if signature and digest held, the evaluator itself refuses an unknown staging.
  const weird = { ...dOld, staging: 'later' };
  r = evaluate(state(weird), plan(weird, { ring: 1, computers: [R1A, R1B] }));
  check('the evaluator refuses an unknown staging on its own → staging_unknown', code(r) === 'staging_unknown', code(r));

  // An all-at-once policy, approved and signed end to end, signs ring 1 first with no evidence.
  const { doc: aDoc, digest: aDig } = core.admitPolicy(dNone, NOW);
  const arec = { policyId: aDoc.policyId, status: 'AWAITING_APPROVAL', doc: aDoc, digest: aDig, decisions: [], signature: null, kid: null, revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: iso(NOW), updatedAt: iso(NOW) };
  core.recordPolicyDecision(arec, m('user_olivia01', 'Olivia'), 'approver', 'approve', NOW, false);
  core.recordPolicyDecision(arec, m('user_quinn001', 'Quinn'), 'approver', 'approve', NOW, false);
  core.signPolicy(arec, k, NOW);
  const out1 = core.signUnderPolicy(arec, { plan: plan(aDoc, { ring: 1, computers: [Cc] }), policyDigest: aDig, evidence: null }, k, business, NOW);
  const out0 = core.signUnderPolicy(arec, { plan: plan(aDoc, { ring: 0, computers: [A, B] }), policyDigest: aDig, evidence: null }, k, business, NOW);
  check('the signer signs both rings of an all-at-once policy in the same window, in either order', out1.job.status === 'SIGNED' && out0.job.status === 'SIGNED' && arec.ledger.length === 2);

  // The gate: under staging none ring 0 proves nothing for another ring, so its canary checks do not apply.
  const done = { endpointId: A.endpointId, status: 'SUCCEEDED', statusReason: null, reconciled: false, reconcileNote: null, resultAt: new Date(NOW.getTime() - 3600_000), result: { outcome: 'succeeded', updates: [{ ...id(CU), state: 'installed' }] }, scan: null };
  const g = (canary) => P.evaluateRingGate({ ring: 0, canary, jobStatus: 'COMPLETED', targets: [done], updates: [id(CU)], failureThreshold: 0, soakHours: 0 }, NOW);
  check('evaluateRingGate: ring 0 of a canary deployment waits for the canary to prove the update took effect', !g(true).ok && g(true).reason.startsWith('canary_'), JSON.stringify(g(true)));
  check('evaluateRingGate: absent means canary (callers before 0.62)', P.evaluateRingGate({ ring: 0, jobStatus: 'COMPLETED', targets: [done], updates: [id(CU)], failureThreshold: 0, soakHours: 0 }, NOW).reason === g(true).reason);
  check('evaluateRingGate: ring 0 of an all-at-once deployment passes on its result alone', g(false).ok, JSON.stringify(g(false)));
}

// ── 0.42: what the portal offers as installable (the agent's Eligible copy) ──
{
  const PO = require(join(dist, 'patching', 'posture.js'));
  const base = { updateId: '5a1b2c3d-0000-4000-8000-000000000001', revision: 1, title: 'x', downloaded: false, rebootBehavior: 0, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 0 };
  const el = (classification, extra = {}) => PO.eligibility({ ...base, classification, ...extra });
  const DRV = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0', DEF = 'e0789628-ce08-4437-be74-2495b842f43b', SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
  check('eligibility: exactly six installable classes', Object.keys(PO.CLASSIFICATIONS).length === 6 && !!PO.CLASSIFICATIONS[DRV] && !!PO.CLASSIFICATIONS[DEF]);
  check('eligibility: a driver that can request input is installable (0.42)', el(DRV, { userInput: true }).ok === true);
  check('eligibility: a definition update is installable, but not if it asks for input', el(DEF).ok === true && el(DEF, { userInput: true }).ok === false);
  check('eligibility: a security update that can request input still is not', el(SEC, { userInput: true }).ok === false);
  check('eligibility: an optional or licence-bound driver is not', el(DRV, { browseOnly: true }).ok === false && el(DRV, { eulaAccepted: false }).ok === false);
  for (const [n, g] of [['Upgrades', '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'], ['Feature Packs', 'b54e7d24-7add-428f-8b75-90a396fa584f'], ['Service Packs', '68c5b0a3-d1a6-4553-ae49-01d3a7827828'], ['Tools', 'b4832bd8-e735-4761-8daf-37f882276dab']]) {
    const e = el(g);
    check(`eligibility: ${n} are never installable, and say so`, e.ok === false && e.reason === `${n} are not installed by a plan`, JSON.stringify(e));
  }
  check('eligibility: unclassified is not installable', el('').ok === false);
  const allowDrv = { classifications: [DRV] };
  check('policyAllowsUpdate: a policy naming drivers lets a driver through, a security-only one does not',
    P.policyAllowsUpdate(allowDrv, { classification: DRV }).ok === true && P.policyAllowsUpdate({ classifications: [SEC] }, { classification: DRV }).ok === false);
}

// ── 0.63 (§76): a policy that never expires — signed, explicit, fail closed ──
{
  const { privateKey } = generateKeyPairSync('ed25519');
  const k = core.loadSigningKey(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const pub = createPublicKey(k.key);
  const business = { default: { customerSignoff: false }, businesses: {} };
  const refused = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };
  const member = (userId, name) => ({ userId, name, credentialId: hex(8), publicKey: hex(16), counter: 0, approve: ['*'], customer: [], addedAt: iso(NOW) });
  const never = (over = {}) => { const d = doc({ expiry: 'never', ...over }); delete d.expiresAt; return d; };
  const approved = (d) => {
    const { doc: dd, digest } = core.admitPolicy(d, NOW);
    const r = { policyId: dd.policyId, status: 'AWAITING_APPROVAL', doc: dd, digest, decisions: [], signature: null, kid: null, revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: iso(NOW), updatedAt: iso(NOW) };
    core.recordPolicyDecision(r, member('user_olivia01', 'Olivia'), 'approver', 'approve', NOW, false);
    core.recordPolicyDecision(r, member('user_quinn001', 'Quinn'), 'approver', 'approve', NOW, false);
    core.signPolicy(r, k, NOW);
    return r;
  };
  // 105 days on (15 weeks, still CST): the same Friday-night window, long past any 90-day cap.
  const LATER = new Date(NOW.getTime() + 105 * 86_400_000);

  check('expiryMsOf: a signed "never" is Infinity', P.expiryMsOf({ expiry: 'never' }) === Infinity);
  check('expiryMsOf: a date is that date', P.expiryMsOf({ expiresAt: iso(NOW) }) === NOW.getTime());
  for (const [what, d] of [['neither', {}], ['both', { expiry: 'never', expiresAt: iso(NOW) }], ['"Never"', { expiry: 'Never' }], ['"forever"', { expiry: 'forever' }], ['true', { expiry: true }], ['null', { expiry: null }], ['a non-date', { expiresAt: 'soon' }], ['a number', { expiresAt: 1 }]]) {
    check(`expiryMsOf: ${what} is unknown (null), never read as "never"`, P.expiryMsOf(d) === null, String(P.expiryMsOf(d)));
  }

  // Admission.
  check('admitPolicy accepts a policy with expiry "never" and no expiresAt', refused(() => core.admitPolicy(never(), NOW)) === null, String(refused(() => core.admitPolicy(never(), NOW))));
  check('admitPolicy refuses expiry "never" alongside an expiresAt → expiry_conflict', refused(() => core.admitPolicy(doc({ expiry: 'never' }), NOW)) === 'expiry_conflict');
  const neither = doc(); delete neither.expiresAt;
  check('admitPolicy refuses a document with neither → expiry_missing', refused(() => core.admitPolicy(neither, NOW)) === 'expiry_missing');
  for (const bad of ['Never', 'forever', 'none', '', null, true, 0, { never: true }]) {
    const d = doc({ expiry: bad }); delete d.expiresAt;
    check(`admitPolicy refuses expiry ${JSON.stringify(bad)} (fail closed)`, refused(() => core.admitPolicy(d, NOW)) === 'invalid_policy');
  }
  const past = { ...never(), expiry: 'sometimes' };
  check('validatePolicyDoc refuses an unknown expiry that got past the schema → expiry_unknown', P.validatePolicyDoc(past, NOW).reason === 'expiry_unknown');
  check('an old document keeps the 90-day cap on its date → expiry_too_far', refused(() => core.admitPolicy(doc({ expiresAt: iso(NOW.getTime() + 91 * 86_400_000) }), NOW)) === 'expiry_too_far');
  check('a "never" document\'s window need only open at some time (there is no expiry to open before)', refused(() => core.admitPolicy(never({ window: { days: ['sat'], start: '22:00', end: '23:00', timezone: 'UTC' } }), NOW)) === null);

  // Deciding plans, 105 days on.
  const rn = approved(never());
  check('a never-expiring policy is ACTIVE 105 days on', core.effectivePolicyStatus(rn, LATER) === 'ACTIVE', core.effectivePolicyStatus(rn, LATER));
  let r = evaluate(state(rn.doc), plan(rn.doc, { nb: LATER }), { now: LATER });
  check('a never-expiring policy\'s canary is decided "ok" 105 days after approval', r.ok, JSON.stringify(r));
  const { job } = core.signUnderPolicy(rn, { plan: plan(rn.doc, { nb: LATER }), policyDigest: rn.digest, evidence: null }, k, business, LATER);
  check('…and the signer signs it, 105 days after approval', job.status === 'SIGNED');
  r = evaluate(state(rn.doc), plan(rn.doc, { nb: new Date(LATER.getTime() + 6 * 3600_000), hours: 1 }), { now: LATER });
  check('never expiring is not "anything goes": still only inside the window → outside_window', code(r) === 'outside_window', code(r));
  r = evaluate(state(rn.doc, { revokedAt: iso(LATER), status: 'REVOKED' }), plan(rn.doc, { nb: LATER }), { now: LATER });
  check('…and revocation still stops it → policy_revoked', code(r) === 'policy_revoked', code(r));
  r = evaluate(state(rn.doc), plan(rn.doc, { nb: LATER, computers: [OTHER] }), { now: LATER });
  check('…and the computers still bind → computer_not_in_policy', code(r) === 'computer_not_in_policy', code(r));

  // An old document with an expiry still stops.
  const old = approved(doc());
  check('an old document with an expiry is EXPIRED after its date', core.effectivePolicyStatus(old, LATER) === 'EXPIRED');
  r = evaluate(state(old.doc), plan(old.doc, { nb: LATER }), { now: LATER });
  check('an old document with an expiry still stops → policy_expired', code(r) === 'policy_expired', code(r));
  check('…and the signer refuses to sign under it', ['policy_expired', 'policy_not_active'].includes(refused(() => core.signUnderPolicy(old, { plan: plan(old.doc, { nb: LATER }), policyDigest: old.digest, evidence: null }, k, business, LATER))));
  const CJ = require(join(dist, 'integration', 'crypto.js')).canonicalJson;
  check('an old document gains no expiry field (its bytes and digest are 0.62\'s)', !('expiry' in old.doc) && P.policyDigest(old.doc) === sha(`rem0te-patch-policy-v1\n${CJ(old.doc)}`));

  // A stored document that says neither, both or something else signs nothing.
  const bad1 = { ...rn.doc, expiry: 'forever' };
  r = evaluate({ ...state(rn.doc), doc: bad1, digest: P.policyDigest(bad1) }, plan(bad1, { nb: LATER }), { now: LATER });
  check('a stored document with an unknown expiry → expiry_unknown, never "never"', code(r) === 'expiry_unknown', code(r));
  check('…and its status is EXPIRED, never ACTIVE', core.effectivePolicyStatus({ ...rn, doc: bad1 }, NOW) === 'EXPIRED');
  const bad2 = { ...rn.doc }; delete bad2.expiry;
  r = evaluate({ ...state(rn.doc), doc: bad2, digest: P.policyDigest(bad2) }, plan(bad2, { nb: LATER }), { now: LATER });
  check('a stored document with neither field → expiry_unknown', code(r) === 'expiry_unknown', code(r));

  // Tampering: the field is inside the digest.
  const stretched = { ...old.doc, expiry: 'never' }; delete stretched.expiresAt;
  r = evaluate({ ...state(old.doc), doc: stretched }, plan(stretched, { nb: LATER }), { now: LATER });
  check('an expiring document edited to "never" → policy_digest_mismatch', code(r) === 'policy_digest_mismatch', code(r));
  check('…and the edited record no longer verifies on the signer', !core.verifyPolicy({ ...old, doc: stretched }, pub));
  const shortened = { ...rn.doc, expiresAt: iso(NOW.getTime() + 86_400_000) }; delete shortened.expiry;
  r = evaluate({ ...state(rn.doc), doc: shortened }, plan(shortened), {});
  check('a "never" document edited to carry a date → policy_digest_mismatch', code(r) === 'policy_digest_mismatch', code(r));
  check('the portal naming the old digest for a "never" document → policy_digest_mismatch', code(evaluate(state(rn.doc), plan(rn.doc, { nb: LATER }), { now: LATER, digest: old.digest })) === 'policy_digest_mismatch');
}

// ── 0.312 (pm.windows-ring-sweep-plan-refresh): the deployment sweep's signer reads are paced and bounded ──
// PatchingService.sweepAutomatic from dist over an in-memory store: a waiting ring plan is refreshed from the
// signer (ActionsService.load) at most once per SWEEP_SIGNER_READ_EVERY_MS and at most SWEEP_SIGNER_READS_PER_PASS
// a pass, longest-ago first; otherwise it is rolled up as stored (no signer call). A plan not waiting is loaded as before.
{
  const PS = require(join(dist, 'patching', 'patching.service.js'));
  const EVERY = PS.SWEEP_SIGNER_READ_EVERY_MS, PER = PS.SWEEP_SIGNER_READS_PER_PASS;
  check('0.312 sweep pacing: bounds are five minutes and fifty reads a pass', EVERY === 300_000 && PER === 50, `${EVERY} ${PER}`);
  // 120 ACTIVE deployments, each with one ring plan awaiting approval; plus one deployment whose plan is dispatched.
  const deps = Array.from({ length: 121 }, (_, i) => ({ id: `dep${String(i).padStart(3, '0')}`, platform: 'windows', status: 'ACTIVE', rings: [{ endpointIds: [`ep${i}`] }], staging: 'canary' }));
  const jobs = deps.map((d, i) => ({ id: `job${String(i).padStart(3, '0')}`, deploymentId: d.id, ring: 0, status: i === 120 ? 'DISPATCHED' : 'AWAITING_APPROVAL', targets: [] }));
  const loads = [], rollups = [];
  const prisma = {
    patchDeployment: { findMany: async () => deps },
    actionJob: { findMany: async (a) => {
      const w = a.where ?? {};
      return jobs.filter((j) => (w.deploymentId?.in ? w.deploymentId.in.includes(j.deploymentId) : j.deploymentId === w.deploymentId) && (!w.status || j.status === w.status)).map((j) => ({ id: j.id, status: j.status }));
    } },
  };
  const actions = { load: async (id) => { loads.push(id); return jobs.find((j) => j.id === id); }, rollup: async (id) => { rollups.push(id); return jobs.find((j) => j.id === id); } };
  const svc = new PS.PatchingService(prisma, {}, {}, {}, actions, {}, {}, {}, {}, {});
  svc.postures = async () => new Map();
  svc.gate = () => ({ ok: false, reason: 'in_progress', detail: '' });
  svc.applyAutomatic = async (d) => d;
  const t0 = new Date('2026-12-28T10:00:00Z');
  const pass = async (at) => { loads.length = 0; rollups.length = 0; await svc.sweepAutomatic(at); return { loads: [...loads], rollups: [...rollups] }; };
  const waitingLoads = (r) => r.loads.filter((id) => id !== 'job120');
  const p1 = await pass(t0);
  check('0.312 sweep pacing: the first pass asks the signer about fifty waiting plans, rolls the rest up as stored', waitingLoads(p1).length === PER && p1.rollups.length === 120 - PER && p1.loads.includes('job120'), JSON.stringify({ l: waitingLoads(p1).length, r: p1.rollups.length }));
  const p2 = await pass(new Date(t0.getTime() + 60_000));
  check('0.312 sweep pacing: a minute later, fifty others (never asked) are asked; none asked a minute ago is asked again', waitingLoads(p2).length === PER && waitingLoads(p2).every((id) => !waitingLoads(p1).includes(id)), JSON.stringify(waitingLoads(p2).slice(0, 3)));
  const p3 = await pass(new Date(t0.getTime() + 120_000));
  check('0.312 sweep pacing: the last twenty are asked on the third pass; nothing starves', waitingLoads(p3).length === 20 && new Set([...waitingLoads(p1), ...waitingLoads(p2), ...waitingLoads(p3)]).size === 120, String(waitingLoads(p3).length));
  const p4 = await pass(new Date(t0.getTime() + 180_000));
  check('0.312 sweep pacing: every waiting plan asked within five minutes: no signer read at all on this pass', waitingLoads(p4).length === 0 && p4.rollups.length === 120 && p4.loads.join() === 'job120', JSON.stringify({ l: p4.loads.length }));
  const p5 = await pass(new Date(t0.getTime() + EVERY));
  check('0.312 sweep pacing: five minutes after the first reads, those fifty (longest ago) are asked again', waitingLoads(p5).length === PER && waitingLoads(p5).every((id) => waitingLoads(p1).includes(id)), String(waitingLoads(p5).length));
  // A plan that stops waiting is forgotten; a dispatched plan is always loaded (its refresh asks no signer).
  jobs[0].status = 'APPROVED';
  await pass(new Date(t0.getTime() + EVERY + 1000));
  check('0.312 sweep pacing: a plan no longer waiting is forgotten (memory bounded by the waiting plans) and loaded as before', !svc.sweepSignerReadAt.has('job000') && svc.sweepSignerReadAt.size === 119 && loads.includes('job000'), String(svc.sweepSignerReadAt.size));
  // ActionsService.refresh itself is unchanged: it alone turns AWAITING_APPROVAL into APPROVED, from the signer's signed envelope.
  const as = readFileSync(join(here, '..', 'src', 'actions', 'actions.service.ts'), 'utf8');
  check('0.312 sweep pacing: approval still comes only from ActionsService.refresh reading the signer (unchanged)', /if \(j\.status !== 'AWAITING_APPROVAL' \|\| !this\.signer\.configured\(\)\) return j;/.test(as) && /next\.status = 'APPROVED'; next\.envelope = env\.data/.test(as));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} patch-policy checks passed`);
