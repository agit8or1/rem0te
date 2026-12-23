#!/usr/bin/env node
// Automatic remediation rules (0.266, §269), run against dist:
//
//   node apps/api/scripts/unit-auto-remediation.mjs
//
// The shared document (actions/remediation-rule.ts): its closed shape (a
// catalog action with fixed parameters, never a command), the rules a schema
// cannot say (protected services, the trigger, the limits, the expiry), the
// approval tiers (one approver for a low risk action, two for a high one),
// the trigger, and evaluateRemediationPlan's refusals one by one: revoked,
// expired, digest, action, parameters, script, display, requester, one
// computer, business, named computers, workstations only, risk, the alert,
// the window, an open plan, the cooldown, the per-hour, per-computer and
// per-alert limits. Then the approval signer in-process on loopback:
// proposing, the approval page, passkey approval at both tiers (the author
// refused), signing a remediation plan with the rule's approvers, the
// signer's own ledger refusing the cooldown, a pause, revocation, direct
// mode, and the CLI. No database, no portal.

import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { createPublicKey, generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const R = require(join(dist, 'actions', 'remediation-rule.js'));
const { startSigner } = require(join(dist, 'approval-signer', 'server.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const hex = (n) => randomBytes(n).toString('hex');

const BIZ_A = 'biz_acme_0001', BIZ_B = 'biz_birch_0001', BIZ_D = 'biz_direct_001';
const AUTHOR = { userId: 'user_requester', name: 'Dana (Business Owner)' };
const C1 = { endpointId: 'ep_frontdesk_a', hostname: 'FRONTDESK', rustdeskId: '123456789', deviceSecretSha256: 'b'.repeat(64) };
const C2 = { endpointId: 'ep_backoffice_a', hostname: 'BACKOFFICE', rustdeskId: '223456789', deviceSecretSha256: 'c'.repeat(64) };
const SVC = { kind: 'service', params: { service: 'Spooler', displayName: 'Print Spooler', op: 'restart' } };
const SPOOLER = { kind: 'spooler_start', params: { service: 'Spooler' } };
const LIM = { cooldownMinutes: 30, maxAttemptsPerAlert: 2, maxPerHour: 3, maxPerDevicePerDay: 4 };

function doc(over = {}) {
  const now = Date.now();
  return {
    schema: R.REMEDIATION_SCHEMA, ruleId: hex(16), name: 'Restart the spooler', businessId: BIZ_A, businessName: 'Acme',
    trigger: { monitorKey: 'svc-spooler', kinds: [], minSeverity: 'WARNING' },
    scope: { kind: 'business' }, workstationsOnly: false, task: SVC, limits: LIM, verifyMinutes: 10,
    createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 30 * 86_400_000).toISOString(),
    createdBy: AUTHOR, reason: 'The spooler stops after driver updates', ...over,
  };
}
const target = (c, biz = BIZ_A, deviceClass = 'WORKSTATION') => ({ endpointId: c.endpointId, businessId: biz, businessName: 'Acme', hostname: c.hostname, deviceClass, rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256 });
const ALERT = (over = {}) => ({ alertId: 'alert_0000001', monitorKey: 'svc-spooler', kind: 'SERVICE_STOPPED', severity: 'WARNING', ...over });
function planFor(d, digest, { targets = [target(C1)], notBefore = new Date(), notAfter, risk = 'high', approvalsRequired, ...over } = {}) {
  const a = R.remediationAction(d.task);
  return {
    schema: 'rem0te-action-plan/1', jobId: hex(16), action: a,
    artifact: { target: 'windows/rem0te-agent.exe', sha256: 'a'.repeat(64) },
    params: d.task.params, targets,
    requestedBy: { userId: d.createdBy.userId, name: d.createdBy.name, via: 'portal' },
    origin: { kind: 'technician', ticketRef: null }, reason: `Automatic remediation "${d.name}" for alert alert_0000001`,
    policy: { risk, approvalsRequired: approvalsRequired ?? (risk === 'high' ? 2 : 1), customerSignoff: false },
    window: { notBefore: new Date(notBefore).toISOString(), notAfter: new Date(notAfter ?? new Date(notBefore).getTime() + 30 * 60_000).toISOString() },
    display: { updates: [], deployment: null, policy: { id: d.ruleId, name: d.name, digest } },
    ...(d.task.kind === 'script' ? { script: d.task.script } : {}),
    createdAt: new Date().toISOString(), approvers: [], signedAt: null, ...over,
  };
}

// ── The document ────────────────────────────────────────────────────────────
{
  const d = doc();
  check('a service rule parses and validates', R.RemediationDoc.safeParse(d).success && R.validateRemediationDoc(d, new Date()).ok);
  check('the document is strict: no command, no extra parameter', !R.RemediationDoc.safeParse({ ...d, command: 'net start spooler' }).success
    && !R.RemediationDoc.safeParse({ ...d, task: { kind: 'service', params: { ...SVC.params, args: '/y' } } }).success
    && !R.RemediationDoc.safeParse({ ...d, task: { kind: 'command', params: { line: 'whoami' } } }).success);
  check('a service rule only starts or restarts: never stop, never a start type', !R.RemediationDoc.safeParse({ ...d, task: { kind: 'service', params: { ...SVC.params, op: 'stop' } } }).success
    && !R.RemediationDoc.safeParse({ ...d, task: { kind: 'service', params: { ...SVC.params, op: 'set_start_type', startType: 'disabled' } } }).success);
  check('a protected service is refused (the catalog\'s own list)', R.validateRemediationDoc(doc({ task: { kind: 'service', params: { service: 'WinDefend', displayName: 'Microsoft Defender Antivirus Service', op: 'restart' } } }), new Date()).reason === 'service_protected'
    && R.validateRemediationDoc(doc({ task: { kind: 'service', params: { service: 'Rem0teAgent', displayName: 'Rem0te agent', op: 'restart' } } }), new Date()).reason === 'service_own');
  check('a trigger names a monitor or a kind', R.validateRemediationDoc(doc({ trigger: { monitorKey: null, kinds: [], minSeverity: 'INFO' } }), new Date()).reason === 'trigger_empty'
    && R.validateRemediationDoc(doc({ trigger: { monitorKey: null, kinds: ['SERVICE_STOPPED'], minSeverity: 'INFO' } }), new Date()).ok);
  check('a site outage has no computer: refused', R.validateRemediationDoc(doc({ trigger: { monitorKey: null, kinds: ['SITE_OUTAGE'], minSeverity: 'INFO' } }), new Date()).reason === 'trigger_no_computer');
  check('the limits are bounded', !R.RemediationDoc.safeParse({ ...d, limits: { ...LIM, cooldownMinutes: 1 } }).success && !R.RemediationDoc.safeParse({ ...d, limits: { ...LIM, maxAttemptsPerAlert: 6 } }).success
    && !R.RemediationDoc.safeParse({ ...d, limits: { ...LIM, maxPerHour: 21 } }).success && !R.RemediationDoc.safeParse({ ...d, verifyMinutes: 1 }).success);
  check('a daily limit below the attempts per alert is refused', R.validateRemediationDoc(doc({ limits: { ...LIM, maxAttemptsPerAlert: 3, maxPerDevicePerDay: 2 } }), new Date()).reason === 'limits_inconsistent');
  check('every rule expires, at most 90 days out; no "never"', R.validateRemediationDoc(doc({ expiresAt: new Date(Date.now() + 91 * 86_400_000).toISOString() }), new Date()).reason === 'expiry_too_far'
    && !R.RemediationDoc.safeParse({ ...d, expiresAt: undefined, expiry: 'never' }).success);
  check('a named computer twice is refused', R.validateRemediationDoc(doc({ scope: { kind: 'computers', computers: [C1, C1] } }), new Date()).reason === 'duplicate_target');
  check('the digest moves with any field', R.remediationDigest(d) !== R.remediationDigest({ ...d, limits: { ...LIM, cooldownMinutes: 31 } }));
}

// ── Approval tiers ──────────────────────────────────────────────────────────
{
  const ap = (userId, role = 'approver') => ({ userId, name: userId, role, credentialSha256: 'x'.repeat(64), at: new Date().toISOString() });
  const high = doc(), low = doc({ task: SPOOLER, workstationsOnly: true }), spoolerAny = doc({ task: SPOOLER, workstationsOnly: false });
  check('a service restart is high risk: two approvers', R.ruleRisk(high) === 'high' && !R.remediationQuorum(high, [ap('user_a')], false) && R.remediationQuorum(high, [ap('user_a'), ap('user_b')], false));
  check('the Print Spooler on workstations only is low risk: one approver (the catalog\'s own tier)', R.ruleRisk(low) === 'low' && R.remediationQuorum(low, [ap('user_a')], false));
  check('the Print Spooler on any computer is high risk: two', R.ruleRisk(spoolerAny) === 'high' && !R.remediationQuorum(spoolerAny, [ap('user_a')], false));
  check('the author never counts', !R.remediationQuorum(low, [ap(AUTHOR.userId)], false));
  check('customer sign-off where required, from someone else', !R.remediationQuorum(low, [ap('user_a')], true) && R.remediationQuorum(low, [ap('user_a'), ap('user_c', 'customer')], true));
  check('direct mode: no approvers, unless sign-off is required', R.remediationQuorum(high, [], false, true) && !R.remediationQuorum(high, [], true, true));
}

// ── The trigger ─────────────────────────────────────────────────────────────
{
  const t = { monitorKey: 'svc-spooler', kinds: [], minSeverity: 'WARNING' };
  check('the named monitor at the severity matches', R.triggerMatches(t, ALERT()) && R.triggerMatches(t, ALERT({ severity: 'CRITICAL' })));
  check('another monitor, or below the severity, does not', !R.triggerMatches(t, ALERT({ monitorKey: 'svc-other' })) && !R.triggerMatches(t, ALERT({ severity: 'INFO' })));
  check('kinds and monitor together must both match', R.triggerMatches({ ...t, kinds: ['SERVICE_STOPPED'] }, ALERT()) && !R.triggerMatches({ ...t, kinds: ['DISK_FREE'] }, ALERT()));
  check('an empty trigger matches nothing', !R.triggerMatches({ monitorKey: null, kinds: [], minSeverity: 'INFO' }, ALERT()));
}

// ── evaluateRemediationPlan ─────────────────────────────────────────────────
{
  const now = new Date();
  const d = doc();
  const digest = R.remediationDigest(d);
  const base = { doc: d, digest, status: 'ACTIVE', approvals: [{ userId: 'user_a', name: 'A', role: 'approver', credentialSha256: 'x'.repeat(64), at: now.toISOString() }, { userId: 'user_b', name: 'B', role: 'approver', credentialSha256: 'y'.repeat(64), at: now.toISOString() }], signatureValid: true, revokedAt: null, ledger: [] };
  const ev = (s, plan, alert = ALERT(), at = now, opts = {}) => { const r = R.evaluateRemediationPlan(s, { plan, ruleDigest: s.digest, alert }, { now: at, customerSignoff: false, ...opts }); return r.ok ? 'ok' : r.code; };
  check('a plan inside the rule is admitted', ev(base, planFor(d, digest)) === 'ok');
  check('revoked → rule_revoked', ev({ ...base, revokedAt: now.toISOString() }, planFor(d, digest)) === 'rule_revoked');
  check('expired → rule_expired', ev(base, planFor(d, digest), ALERT(), new Date(Date.parse(d.expiresAt) + 1000)) === 'rule_expired');
  check('awaiting approval → rule_not_active', ev({ ...base, status: 'AWAITING_APPROVAL' }, planFor(d, digest)) === 'rule_not_active');
  check('a signature that does not verify → rule_signature_invalid', ev({ ...base, signatureValid: false }, planFor(d, digest)) === 'rule_signature_invalid');
  check('one approval on a high risk rule → rule_not_approved', ev({ ...base, approvals: base.approvals.slice(0, 1) }, planFor(d, digest)) === 'rule_not_approved');
  check('a changed document → rule_digest_mismatch', ev({ ...base, doc: { ...d, limits: { ...LIM, maxPerHour: 20 } } }, planFor(d, digest)) === 'rule_digest_mismatch');
  check('another action → action_not_in_rule', ev(base, planFor(d, digest, { action: { id: 'windows.service.restart', version: 1 } })) === 'action_not_in_rule');
  check('other parameters → params_not_in_rule', ev(base, planFor(d, digest, { params: { ...SVC.params, op: 'stop' } })) === 'params_not_in_rule'
    && ev(base, planFor(d, digest, { params: { ...SVC.params, service: 'W32Time' } })) === 'params_not_in_rule');
  check('a script smuggled onto a service rule → script_not_in_rule', ev(base, planFor(d, digest, { script: { allowlistId: 'a'.repeat(32) } })) === 'script_not_in_rule');
  check('a plan naming another rule → bad_display', ev(base, planFor(d, digest, { display: { updates: [], deployment: null, policy: { id: hex(16), name: 'x', digest } } })) === 'bad_display');
  check('another requester → requester_mismatch', ev(base, planFor(d, digest, { requestedBy: { userId: 'user_someone', name: 'S', via: 'portal' } })) === 'requester_mismatch'
    && ev(base, planFor(d, digest, { requestedBy: { ...AUTHOR, via: 'clientst0r' } })) === 'requester_mismatch');
  check('an AI suggestion → origin_mismatch', ev(base, planFor(d, digest, { origin: { kind: 'ai_suggestion', ticketRef: null } })) === 'origin_mismatch');
  check('two computers → one_computer', ev(base, planFor(d, digest, { targets: [target(C1), target(C2)] })) === 'one_computer');
  check('another business\'s computer → computer_not_in_rule', ev(base, planFor(d, digest, { targets: [target(C1, BIZ_B)] })) === 'computer_not_in_rule');
  const named = doc({ scope: { kind: 'computers', computers: [C1] } });
  const nd = R.remediationDigest(named);
  check('a named-computer rule: another computer → computer_not_in_rule', ev({ ...base, doc: named, digest: nd }, planFor(named, nd, { targets: [target(C2)] })) === 'computer_not_in_rule');
  check('a named-computer rule: a re-enrolled identity → computer_not_in_rule', ev({ ...base, doc: named, digest: nd }, planFor(named, nd, { targets: [{ ...target(C1), deviceSecretSha256: 'd'.repeat(64) }] })) === 'computer_not_in_rule');
  check('a named-computer rule: that computer is admitted', ev({ ...base, doc: named, digest: nd }, planFor(named, nd)) === 'ok');
  const ws = doc({ task: SPOOLER, workstationsOnly: true });
  const wd = R.remediationDigest(ws);
  const one = { ...base, doc: ws, digest: wd, approvals: base.approvals.slice(0, 1) };
  check('a low risk workstation rule with one approver signs a low risk plan', ev(one, planFor(ws, wd, { risk: 'low' })) === 'ok');
  check('… never on a server (workstations only)', ev(one, planFor(ws, wd, { risk: 'high', targets: [target(C1, BIZ_A, 'SERVER')] })) === 'computer_not_in_rule');
  check('the plan\'s risk must be the catalog\'s for the computer → risk_mismatch', ev(one, planFor(ws, wd, { risk: 'high' })) === 'risk_mismatch');
  const anyClass = doc({ task: SPOOLER, workstationsOnly: false });
  const ad = R.remediationDigest(anyClass);
  check('a Print Spooler rule on any computer needs two approvals before anything', ev({ ...base, doc: anyClass, digest: ad, approvals: base.approvals.slice(0, 1) }, planFor(anyClass, ad, { risk: 'low' })) === 'rule_not_approved'
    && ev({ ...base, doc: anyClass, digest: ad }, planFor(anyClass, ad, { risk: 'high', targets: [target(C1, BIZ_A, 'SERVER')] })) === 'ok');
  check('no alert → alert_invalid; an alert the trigger does not match → trigger_mismatch', ev(base, planFor(d, digest), null) === 'alert_invalid' && ev(base, planFor(d, digest), ALERT({ monitorKey: 'disk-c' })) === 'trigger_mismatch'
    && ev(base, planFor(d, digest), ALERT({ severity: 'INFO' })) === 'trigger_mismatch');
  check('a plan that starts later → window_not_now', ev(base, planFor(d, digest, { notBefore: new Date(now.getTime() + 30 * 60_000) })) === 'window_not_now');
  check('a plan valid over an hour → window_too_long', ev(base, planFor(d, digest, { notAfter: new Date(now.getTime() + 61 * 60_000) })) === 'window_too_long');
  const e = (over = {}) => ({ jobId: hex(16), endpointId: C1.endpointId, alertId: 'alert_older01', signedAt: new Date(now.getTime() - 40 * 60_000).toISOString(), notBefore: new Date(now.getTime() - 40 * 60_000).toISOString(), notAfter: new Date(now.getTime() - 10 * 60_000).toISOString(), planSha256: 'f'.repeat(64), ...over });
  check('an open plan for the same computer → previous_run_open', ev({ ...base, ledger: [e({ notAfter: new Date(now.getTime() + 60_000).toISOString() })] }, planFor(d, digest)) === 'previous_run_open');
  check('inside the cooldown (from the signer\'s ledger) → cooldown', ev({ ...base, ledger: [e({ signedAt: new Date(now.getTime() - 20 * 60_000).toISOString() })] }, planFor(d, digest)) === 'cooldown');
  check('after the cooldown it is admitted', ev({ ...base, ledger: [e()] }, planFor(d, digest)) === 'ok');
  check('the cooldown is per computer', ev({ ...base, ledger: [e({ endpointId: C2.endpointId, signedAt: new Date(now.getTime() - 5 * 60_000).toISOString() })] }, planFor(d, digest)) === 'ok');
  const hourFull = [1, 2, 3].map((i) => e({ endpointId: `ep_other_${i}000`, signedAt: new Date(now.getTime() - i * 60_000).toISOString(), notAfter: new Date(now.getTime() - 1000).toISOString() }));
  check('the rule\'s hourly limit → rule_rate_limit', ev({ ...base, ledger: hourFull }, planFor(d, digest)) === 'rule_rate_limit');
  const dayFull = [2, 4, 6, 8].map((h) => e({ signedAt: new Date(now.getTime() - h * 3_600_000).toISOString(), alertId: `alert_d${h}000000` }));
  check('the per-computer daily limit → device_rate_limit', ev({ ...base, ledger: dayFull }, planFor(d, digest)) === 'device_rate_limit');
  const tried = [2, 4].map((h) => e({ signedAt: new Date(now.getTime() - h * 3_600_000).toISOString(), alertId: 'alert_0000001' }));
  check('the attempts per alert → attempts_exhausted', ev({ ...base, ledger: tried }, planFor(d, digest)) === 'attempts_exhausted');
  check('another alert on the same computer still gets its attempts', ev({ ...base, ledger: tried }, planFor(d, digest), ALERT({ alertId: 'alert_0000002' })) === 'ok');
  check('direct mode: a rule with no approvals is admitted only while the business is direct', ev({ ...base, approvals: [] }, planFor(d, digest), ALERT(), now, { direct: true }) === 'ok' && ev({ ...base, approvals: [] }, planFor(d, digest)) === 'rule_not_approved');
  check('a business now requiring sign-off → rule_mismatch', ev(base, planFor(d, digest), ALERT(), now, { customerSignoff: true }) === 'rule_mismatch');
}

// ── The approval signer, in-process ─────────────────────────────────────────
const dir = mkdtempSync(join(tmpdir(), 'rem0te-remediation-'));
const { privateKey } = generateKeyPairSync('ed25519');
writeFileSync(join(dir, 'signer.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const people = {
  requester: syntheticPasskey(AUTHOR),
  olivia: syntheticPasskey({ userId: 'user_olivia01', name: 'Olivia' }),
  quinn: syntheticPasskey({ userId: 'user_quinn001', name: 'Quinn' }),
};
const member = (p, approve, customer = []) => ({ userId: p.userId, name: p.name, credentialId: p.credentialId, publicKey: p.publicKey, counter: 0, approve, customer, addedAt: new Date().toISOString() });
writeFileSync(join(dir, 'roster.json'), JSON.stringify({ members: [member(people.requester, ['*']), member(people.olivia, ['*']), member(people.quinn, ['*'])] }));
writeFileSync(join(dir, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: { [BIZ_D]: { customerSignoff: false, approval: 'direct' } } }));
const ORIGIN = 'http://127.0.0.1:39291';
const s = startSigner({ dir, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
await Promise.all([s.internal, s.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
const INTERNAL = `http://127.0.0.1:${s.internal.address().port}`;
const PUBLIC = `http://127.0.0.1:${s.pub.address().port}`;
const j = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* not JSON */ } return { status: r.status, body: b }; };
const post = (path, body) => j(`${INTERNAL}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const pub = (id, path, body, origin = ORIGIN) => j(`${PUBLIC}/approve/remediation/${id}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}) }, body: JSON.stringify(body) });
async function decide(id, who, decision = 'approve') {
  const c = await pub(id, '/challenge', { decision, role: 'approver' });
  if (c.status !== 200) return c;
  return pub(id, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
const keysDoc = (await j(`${INTERNAL}/internal/v1/keys`)).body;
function verifyEnvelope(env) {
  if (!env) return null;
  const k = keysDoc.keys.find((x) => x.kid === env.kid);
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(k.ed25519, 'base64')]);
  const bytes = Buffer.from(env.plan, 'base64');
  return verify(null, Buffer.concat([Buffer.from('rem0te-action-plan-v1\n'), bytes]), createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(env.sig, 'base64')) ? JSON.parse(bytes.toString('utf8')) : null;
}
const cli = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir } });

try {
  const caps = (await j(`${INTERNAL}/internal/v1/capabilities`)).body;
  check('the signer says it supports remediation rules', caps?.remediations === 1, JSON.stringify(caps));

  // A high risk rule: two approvals.
  const d = doc();
  const digest = R.remediationDigest(d);
  let r = await post('/internal/v1/remediations', { rule: d });
  check('a valid rule is admitted awaiting approval', r.status === 201 && r.body.status === 'AWAITING_APPROVAL' && r.body.digest === digest && r.body.approvalUrl === `${ORIGIN}/approve/remediation/${d.ruleId}`, JSON.stringify(r.body));
  r = await post('/internal/v1/remediations', { rule: { ...d, reason: 'changed' } });
  check('another document under the same id is refused', r.status === 409 && r.body.error === 'rule_id_reused', JSON.stringify(r.body));
  r = await post('/internal/v1/remediations', { rule: { ...doc(), task: { kind: 'service', params: { service: 'WinDefend', displayName: 'Microsoft Defender Antivirus Service', op: 'restart' } } } });
  check('a protected service is refused at the signer too', r.status === 409 && r.body.error === 'service_protected', JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: planFor(d, digest), ruleDigest: digest, alert: ALERT() });
  check('nothing is signed under a rule awaiting approval', r.status === 409 && r.body.error === 'rule_not_active', JSON.stringify(r.body));
  for (const path of ['approve', 'activate', 'unrevoke']) {
    r = await post(`/internal/v1/remediations/${d.ruleId}/${path}`, { status: 'ACTIVE' });
    check(`no internal route ${path}s a rule`, r.status === 404, `${r.status}`);
  }

  const html = await (await fetch(`${PUBLIC}/approve/remediation/${d.ruleId}`)).text();
  check('the approval page says when, what, where, the limits and what the signer cannot know', /Automatic remediation: Restart the spooler/.test(html) && /svc-spooler/.test(html) && /Restart the Windows service Spooler/.test(html)
    && /any computer of Acme/.test(html) && /30 minute\(s\) apart/.test(html) && /cannot tell whether the alert is real/.test(html) && /2 approvers \(high risk\)/.test(html));

  r = await decide(d.ruleId, people.requester);
  check('the author cannot approve their own rule', r.status === 403 && r.body.error === 'requester_cannot_approve', JSON.stringify(r.body));
  r = await pub(d.ruleId, '/challenge', { decision: 'approve', role: 'approver' }, 'https://evil.example.com');
  check('a cross-origin challenge is refused', r.status === 403);
  r = await decide(d.ruleId, people.olivia);
  check('one approval is not enough for a high risk rule', r.status === 200 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  r = await decide(d.ruleId, people.quinn);
  check('a second approver makes it ACTIVE', r.status === 200 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  const p1 = planFor(d, digest);
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: p1, ruleDigest: digest, alert: ALERT() });
  const signed = verifyEnvelope((await j(`${INTERNAL}/internal/v1/plans/${p1.jobId}`)).body?.envelope);
  check('a remediation plan inside the rule is signed at once, with the rule\'s two approvers', r.status === 201 && !!signed && signed.approvers.length === 2 && signed.approvers.every((a) => a.userId !== AUTHOR.userId), JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: p1, ruleDigest: digest, alert: ALERT() });
  check('the same plan again gets the same answer', r.status === 201 && r.body.jobId === p1.jobId, JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: planFor(d, digest), ruleDigest: digest, alert: ALERT({ alertId: 'alert_0000009' }) });
  check('a second plan for the same computer while the first is open → previous_run_open (the signer\'s own ledger)', r.status === 409 && r.body.error === 'previous_run_open', JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: planFor(d, digest, { params: { ...SVC.params, op: 'stop' } }), ruleDigest: digest, alert: ALERT() });
  check('a stop under a restart rule is refused (the catalog would allow it; the rule does not)', r.status === 409 && r.body.error === 'params_not_in_rule', JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${d.ruleId}/plans`, { plan: planFor(d, digest, { targets: [target(C2, BIZ_B)] }), ruleDigest: digest, alert: ALERT() });
  check('another customer\'s computer is refused', r.status === 409 && r.body.error === 'computer_not_in_rule', JSON.stringify(r.body));
  const st = (await j(`${INTERNAL}/internal/v1/remediations/${d.ruleId}`)).body;
  check('the status read mirrors approvals, signed plans and refusals', st.status === 'ACTIVE' && st.approvals.length === 2 && st.signedPlans === 1 && st.refusals.length >= 2, JSON.stringify(st).slice(0, 300));

  // A low risk rule: one approval is enough.
  const lo = doc({ name: 'Start the spooler on tills', task: SPOOLER, workstationsOnly: true });
  const lod = R.remediationDigest(lo);
  r = await post('/internal/v1/remediations', { rule: lo });
  r = await decide(lo.ruleId, people.olivia);
  check('a low risk rule is ACTIVE after one approval', r.status === 200 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  const pl = planFor(lo, lod, { risk: 'low' });
  r = await post(`/internal/v1/remediations/${lo.ruleId}/plans`, { plan: pl, ruleDigest: lod, alert: ALERT() });
  const sl = verifyEnvelope((await j(`${INTERNAL}/internal/v1/plans/${pl.jobId}`)).body?.envelope);
  check('its plan is signed with its one approver, at low risk', r.status === 201 && sl?.approvers.length === 1 && sl.policy.risk === 'low' && sl.policy.approvalsRequired === 1, JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${lo.ruleId}/plans`, { plan: planFor(lo, lod, { risk: 'high', approvalsRequired: 2, targets: [target(C2, BIZ_A, 'SERVER')] }), ruleDigest: lod, alert: ALERT() });
  check('… and never a server', r.status === 409 && r.body.error === 'computer_not_in_rule', JSON.stringify(r.body));

  // A pause on the signer stops it.
  const pz = await post('/internal/v1/pauses', { scope: 'business', businessId: BIZ_A, reason: 'unit test pause', ref: 'unit-test' });
  r = await post(`/internal/v1/remediations/${lo.ruleId}/plans`, { plan: planFor(lo, lod, { risk: 'low', targets: [target(C2)] }), ruleDigest: lod, alert: ALERT({ alertId: 'alert_0000003' }) });
  check('a pause on the signer refuses every remediation plan', pz.status === 201 && r.status === 409 && r.body.error === 'paused', JSON.stringify(r.body));
  const cl = cli(['pause', 'clear', '--id', pz.body.id, '--reason', 'unit test over']);
  check('(the operator clears the pause)', cl.status === 0, cl.stderr);

  // Revocation is one-way.
  r = await post(`/internal/v1/remediations/${lo.ruleId}/revoke`, { reason: 'no longer wanted' });
  check('the portal may revoke a rule', r.status === 200 && r.body.status === 'REVOKED', JSON.stringify(r.body));
  r = await post(`/internal/v1/remediations/${lo.ruleId}/plans`, { plan: planFor(lo, lod, { risk: 'low', targets: [target(C2)] }), ruleDigest: lod, alert: ALERT({ alertId: 'alert_0000004' }) });
  check('nothing is signed under a revoked rule → rule_revoked', r.status === 409 && r.body.error === 'rule_revoked', JSON.stringify(r.body));
  r = await post('/internal/v1/remediations', { rule: lo });
  check('proposing the same document again does not revive it', (await j(`${INTERNAL}/internal/v1/remediations/${lo.ruleId}`)).body.status === 'REVOKED');

  // Direct mode.
  const dd = doc({ businessId: BIZ_D, businessName: 'Direct Co' });
  r = await post('/internal/v1/remediations', { rule: dd });
  check('in direct mode the rule is ACTIVE at admission', r.status === 201 && r.body.status === 'ACTIVE' && r.body.direct === true, JSON.stringify(r.body));
  const ddg = R.remediationDigest(dd);
  const pd = planFor(dd, ddg, { targets: [target(C1, BIZ_D)], policy: { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' } });
  r = await post(`/internal/v1/remediations/${dd.ruleId}/plans`, { plan: pd, ruleDigest: ddg, alert: ALERT() });
  const sd = verifyEnvelope((await j(`${INTERNAL}/internal/v1/plans/${pd.jobId}`)).body?.envelope);
  check('a direct-mode remediation plan is signed with no approvers', r.status === 201 && !!sd && sd.approvers.length === 0 && sd.policy.approval === 'direct', JSON.stringify(r.body));

  // The CLI.
  const out = cli(['remediation', 'list']);
  check('`remediation list` shows each rule and whether its signature verifies', out.status === 0 && out.stdout.includes(d.ruleId) && /signature ok/.test(out.stdout) && /REVOKED/.test(out.stdout) && /approvals=direct/.test(out.stdout), out.stderr || out.stdout.slice(0, 300));
  const rv = cli(['remediation', 'revoke', '--id', d.ruleId, '--reason', 'operator revoked']);
  check('`remediation revoke` revokes on the signer host', rv.status === 0 && (await j(`${INTERNAL}/internal/v1/remediations/${d.ruleId}`)).body.status === 'REVOKED', rv.stderr);
  check('a second revoke is refused (the first stands)', cli(['remediation', 'revoke', '--id', d.ruleId, '--reason', 'again']).status !== 0);
} finally {
  await s.close();
  rmSync(dir, { recursive: true, force: true });
}

const loaded = Object.keys(require.cache).filter((k) => /node_modules[\\/](@nestjs|@prisma|\.prisma)/.test(k));
check('the remediation evaluator and the signer load no Nest or Prisma module', loaded.length === 0, loaded.slice(0, 3).join(', '));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} auto-remediation checks passed`);
