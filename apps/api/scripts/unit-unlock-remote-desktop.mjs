#!/usr/bin/env node
// 0.192 "Unlock remote desktop" (the owner's request of 2026-12-12: "We need a
// way to kill a 'locked' privacy session").
//
// The service restart's one other closed form is exactly
// { service: 'RustDesk', ignoreRemoteSession: true }. This proves, against the
// compiled API (run `npx nest build` first):
//   - the catalog accepts that form and the plain forms, and refuses the flag
//     false, as a string, beside another service, or with anything else;
//   - the signer's own admission rule (validatePlanAction, which the signer
//     build loads) agrees;
//   - the portal refuses the unlock to an agent before 0.192 with
//     UNLOCK_NEEDS_NEWER_AGENT, and nothing else is refused for it;
//   - the web request, the device tool and the agent use the same values.
// The Go side is internal/action/maintenance_test.go
// (TestRustdeskUnlockIgnoresTheSession, TestRustdeskUnlockClosedForm).
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const repo = join(here, '..', '..', '..');
const read = (...p) => readFileSync(join(repo, ...p), 'utf8');

let pass = 0, fail = 0;
const check = (m, c, d = '') => { if (c) { pass++; console.log(`  ✓ ${m}`); } else { fail++; console.log(`  ✗ ${m}${d ? ` — ${d}` : ''}`); } };

const cat = dist('actions', 'catalog.js');
const { SERVICE_RESTART, UNLOCK_SERVICE, UNLOCK_MIN_AGENT_VERSION, UNLOCK_REASON, restartUnlocks, validatePlanAction } = cat;
const ok = (p) => SERVICE_RESTART.params.safeParse(p).success;

// ── The closed form ─────────────────────────────────────────────────────────
check('the unlock service is RustDesk and the first agent is 0.192.0', UNLOCK_SERVICE === 'RustDesk' && UNLOCK_MIN_AGENT_VERSION === '0.192.0');
check('the unlock form is accepted', ok({ service: 'RustDesk', ignoreRemoteSession: true }));
check('every plain restart is still accepted', ['Spooler', 'wuauserv', 'BITS', 'W32Time', 'WinRM', 'RustDesk'].every((s) => ok({ service: s })));
for (const [name, p] of [
  ['the flag beside the Print Spooler', { service: 'Spooler', ignoreRemoteSession: true }],
  ['the flag beside WinRM', { service: 'WinRM', ignoreRemoteSession: true }],
  ['the flag beside a lower-case rustdesk', { service: 'rustdesk', ignoreRemoteSession: true }],
  ['the flag false', { service: 'RustDesk', ignoreRemoteSession: false }],
  ['the flag as a string', { service: 'RustDesk', ignoreRemoteSession: 'true' }],
  ['the flag as 1', { service: 'RustDesk', ignoreRemoteSession: 1 }],
  ['the flag null', { service: 'RustDesk', ignoreRemoteSession: null }],
  ['the scheduled restart\'s other flag', { service: 'RustDesk', onlyIfRequired: true }],
  ['both flags', { service: 'RustDesk', ignoreRemoteSession: true, onlyIfRequired: true }],
  ['an extra field', { service: 'RustDesk', ignoreRemoteSession: true, command: 'whoami' }],
  ['the flag alone', { ignoreRemoteSession: true }],
  ['nothing', {}],
]) check(`refused: ${name}`, !ok(p) && !restartUnlocks(p), JSON.stringify(p));
check('restartUnlocks is true only for the unlock form', restartUnlocks({ service: 'RustDesk', ignoreRemoteSession: true }) && !restartUnlocks({ service: 'RustDesk' }) && !restartUnlocks(null));
check('it stays a high-risk, one-computer action that is never offered to ClientSt0r', SERVICE_RESTART.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && SERVICE_RESTART.maxTargets === 1 && SERVICE_RESTART.integration === false);
check('its warning says the unlock ends every session and privacy mode', SERVICE_RESTART.warnings.some((w) => /Unlock remote desktop/.test(w) && /every open RustDesk session/.test(w) && /privacy mode/.test(w)));

// ── The signer's admission rule (validatePlanAction) ───────────────────────
const target = { endpointId: 'ep_frontdesk_a', businessId: 'biz_acme_0001', businessName: 'Acme', hostname: 'FRONTDESK', deviceClass: 'WORKSTATION', rustdeskId: '123456789', deviceSecretSha256: 'b'.repeat(64) };
const plan = (params) => ({
  schema: 'rem0te-action-plan/1', jobId: 'a'.repeat(32), action: { id: 'windows.service.restart', version: 1 },
  artifact: { target: 'windows/rem0te-agent.exe', sha256: 'a'.repeat(64) }, params, targets: [target],
  requestedBy: { userId: 'user_req0001', name: 'Requester', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: UNLOCK_REASON,
  policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false },
  window: { notBefore: new Date(Date.now() - 60_000).toISOString(), notAfter: new Date(Date.now() + 3_600_000).toISOString() },
  createdAt: new Date().toISOString(), approvers: [], signedAt: null,
});
check('signer: the unlock plan passes the action rule', validatePlanAction(plan({ service: 'RustDesk', ignoreRemoteSession: true })).ok === true, JSON.stringify(validatePlanAction(plan({ service: 'RustDesk', ignoreRemoteSession: true }))));
for (const p of [{ service: 'Spooler', ignoreRemoteSession: true }, { service: 'RustDesk', ignoreRemoteSession: false }, { service: 'RustDesk', ignoreRemoteSession: true, extra: 1 }]) {
  const v = validatePlanAction(plan(p));
  check(`signer: refused as params_not_allowed: ${JSON.stringify(p)}`, v.ok === false && v.reason === 'params_not_allowed', JSON.stringify(v));
}
const low = validatePlanAction({ ...plan({ service: 'RustDesk', ignoreRemoteSession: true }), policy: { risk: 'low', approvalsRequired: 1, customerSignoff: false } });
check('signer: an unlock claimed as low risk is refused', low.ok === false && low.reason === 'risk_mismatch', JSON.stringify(low));

// ── The portal's agent check (assertTargetReady, createPlan's own lines) ───
const { ActionsService } = dist('actions', 'actions.service.js');
const svc = Object.create(ActionsService.prototype);
svc.policy = { evaluateAction: async () => ({ ok: true }) };
svc.readiness = () => null;
svc.blocking = async () => null;
svc.audit = { log: async () => undefined };
const ep = (agentVersion) => ({ id: 'ep-0001', hostname: 'DESKTOP-1', name: 'DESKTOP-1', agentVersion, tenantId: 't', customerId: 'c' });
const ready = async (v, params) => { try { await svc.assertTargetReady({ userId: 'u' }, ep(v), SERVICE_RESTART, 'high', params, false, false); return null; } catch (e) { return e.getResponse?.() ?? { code: String(e) }; } };
const UNLOCK = { service: 'RustDesk', ignoreRemoteSession: true };
for (const v of ['0.191.3', '0.54.0']) {
  const r = await ready(v, UNLOCK);
  check(`portal: an agent ${v} is refused the unlock (UNLOCK_NEEDS_NEWER_AGENT)`, r?.code === 'UNLOCK_NEEDS_NEWER_AGENT' && /0\.192\.0/.test(r.message ?? ''), JSON.stringify(r));
}
{
  // An agent that never said its version is refused already by the 0.54 flag check; either way it is never proposed.
  const r = await ready(null, UNLOCK);
  check('portal: an agent that never said its version is refused the unlock', r?.code === 'ENDPOINT_NOT_READY' || r?.code === 'UNLOCK_NEEDS_NEWER_AGENT', JSON.stringify(r));
}
check('portal: an agent 0.192.0 is not refused the unlock', (await ready('0.192.0', UNLOCK)) === null);
check('portal: a later agent is not refused the unlock', (await ready('0.193.1', UNLOCK)) === null);
check('portal: an older agent is still offered the plain RustDesk restart', (await ready('0.191.3', { service: 'RustDesk' })) === null);

// ── The same values everywhere ──────────────────────────────────────────────
const web = read('apps', 'web', 'components', 'endpoints', 'workspace', 'unlock-remote-desktop.tsx');
check('web: the request is exactly the unlock form, with the catalog\'s reason', /actionId: 'windows\.service\.restart',\s*version: 1,\s*params: \{ service: 'RustDesk', ignoreRemoteSession: true \},/.test(web) && web.includes(`reason: '${UNLOCK_REASON}'`));
check('web: it asks with useConfirm() before it requests anything', /if \(await confirmAsk\([\s\S]{0,400}?\)\) request\.mutate\(\);/.test(web) && !/window\.confirm/.test(web));
const tools = read('apps', 'web', 'lib', 'device-tools.ts');
check('web: the tool names the same first agent', tools.includes(`UNLOCK_MIN_AGENT = '${UNLOCK_MIN_AGENT_VERSION}'`));
const go = read('tools', 'windows-installer', 'internal', 'action', 'maintenance.go');
check('agent: the same service', /const UnlockService = "RustDesk"/.test(go));
const ver = JSON.parse(read('version.json')).version;
check('this release is the one that adds it', ver.localeCompare(UNLOCK_MIN_AGENT_VERSION, undefined, { numeric: true }) >= 0, ver);

console.log(fail ? `✗ ${fail} failed, ${pass} passed` : `✓ ${pass} unlock checks passed`);
process.exit(fail ? 1 : 0);
