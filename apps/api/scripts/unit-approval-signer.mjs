#!/usr/bin/env node
// Tests for the approval signer (src/approval-signer), run against dist:
//
//   node apps/api/scripts/unit-approval-signer.mjs
//
// It starts the signer in-process on loopback with a scratch directory, and
// approves with synthetic passkeys (scripts/lib/synthetic-passkey.mjs) that the
// signer's real WebAuthn verification checks. No database, no portal: the
// point of the signer is that it needs neither to decide.

import { mkdtempSync, readFileSync, writeFileSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { generateKeyPairSync, verify, createPublicKey, randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';
import { deviceKey, signStatement, resultStatement, scanStatement } from './lib/device-sign.mjs';
import { createHash } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const { startSigner } = require(join(dist, 'approval-signer', 'server.js'));
const core = require(join(dist, 'approval-signer', 'core.js'));
const { canonicalJson } = require(join(dist, 'integration', 'crypto.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── fixtures ────────────────────────────────────────────────────────────────
const dir = mkdtempSync(join(tmpdir(), 'rem0te-signer-'));
const { privateKey } = generateKeyPairSync('ed25519');
writeFileSync(join(dir, 'signer.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });

const BIZ_A = 'biz_acme_0001', BIZ_B = 'biz_birch_0001';
const people = {
  requester: syntheticPasskey({ userId: 'user_requester', name: 'Dana (L2)' }),
  olivia: syntheticPasskey({ userId: 'user_olivia01', name: 'Olivia' }),
  quinn: syntheticPasskey({ userId: 'user_quinn001', name: 'Quinn' }),
  owen: syntheticPasskey({ userId: 'user_owen0001', name: 'Owen (Acme owner)' }),
  birchOnly: syntheticPasskey({ userId: 'user_birch001', name: 'Bea (Birch only)' }),
  gone: syntheticPasskey({ userId: 'user_gone0001', name: 'Former approver' }),
  stranger: syntheticPasskey({ userId: 'user_strange1', name: 'Not on roster' }),
};
const member = (p, approve, customer = [], extra = {}) => ({ userId: p.userId, name: p.name, credentialId: p.credentialId, publicKey: p.publicKey, counter: 0, approve, customer, addedAt: new Date().toISOString(), ...extra });
writeFileSync(join(dir, 'roster.json'), JSON.stringify({ members: [
  member(people.requester, ['*']), // a requester who is ALSO an approver: must still not approve their own
  member(people.olivia, ['*']),
  member(people.quinn, [BIZ_A]),
  member(people.owen, [], [BIZ_A]),
  member(people.birchOnly, [BIZ_B]),
  member(people.gone, ['*'], [], { disabled: true }),
] }));
writeFileSync(join(dir, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: { [BIZ_B]: { customerSignoff: true } } }));
const rosterBefore = readFileSync(join(dir, 'roster.json'), 'utf8');

const ORIGIN = 'http://127.0.0.1:39201';
// 0.191.6 (sec.r05-challenge-expiry): the signer's clock is injected, so a
// prompt's five-minute life can be crossed without waiting. Zero except
// inside the expiry checks below, which put it back.
let clockSkewMs = 0;
const s = startSigner({ dir, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0, now: () => new Date(Date.now() + clockSkewMs) });
await Promise.all([s.internal, s.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
const INTERNAL = `http://127.0.0.1:${s.internal.address().port}`;
const PUBLIC = `http://127.0.0.1:${s.pub.address().port}`;

const jobId = () => randomBytes(16).toString('hex');
const UPD_ID = { updateId: '5a1b2c3d-0000-4000-8000-000000000001', revision: 201 };
const AGENT_SHA = 'a'.repeat(64);
function plan({ biz = BIZ_A, deviceClass = 'WORKSTATION', customerSignoff = false, risk, approvalsRequired, hours = 4, origin = { kind: 'technician', ticketRef: null }, ...over } = {}) {
  const now = Date.now();
  risk ??= deviceClass === 'WORKSTATION' ? 'low' : 'high';
  approvalsRequired ??= risk === 'low' ? 1 : 2;
  return {
    schema: 'rem0te-action-plan/1', jobId: jobId(),
    action: { id: 'windows.service.start', version: 1 },
    artifact: { target: 'windows/rem0te-agent.exe', sha256: AGENT_SHA },
    params: { service: 'Spooler' },
    targets: [{ endpointId: 'ep_frontdesk_a', businessId: biz, businessName: biz === BIZ_A ? 'Acme' : 'Birch', hostname: 'FRONTDESK', deviceClass, rustdeskId: '123456789', deviceSecretSha256: 'b'.repeat(64) }],
    requestedBy: { userId: people.requester.userId, name: people.requester.name, via: 'portal' },
    origin, reason: 'Print queue stuck; spooler stopped',
    policy: { risk, approvalsRequired, customerSignoff },
    window: { notBefore: new Date(now - 60_000).toISOString(), notAfter: new Date(now + hours * 3_600_000).toISOString() },
    createdAt: new Date(now).toISOString(), approvers: [], signedAt: null, ...over,
  };
}
const j = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* not JSON */ } return { status: r.status, body: b }; };
const submit = (p) => j(`${INTERNAL}/internal/v1/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: p }) });
const pubPost = (id, path, body, origin = ORIGIN) => j(`${PUBLIC}/approve/${id}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}) }, body: JSON.stringify(body) });
async function decide(id, who, { decision = 'approve', role = 'approver', forge = {}, origin = ORIGIN } = {}) {
  const c = await pubPost(id, '/challenge', { decision, role }, origin);
  if (c.status !== 200) return c;
  const assertion = who.assert(c.body.options, { origin: ORIGIN, ...forge });
  return pubPost(id, '/decide', { challengeId: c.body.challengeId, assertion }, origin);
}
const keysDoc = (await j(`${INTERNAL}/internal/v1/keys`)).body;
function verifyEnvelope(env) {
  if (!env) return null;
  const k = keysDoc.keys.find((x) => x.kid === env.kid);
  if (!k) return null;
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(k.ed25519, 'base64')]);
  const pub = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const bytes = Buffer.from(env.plan, 'base64');
  const ok = verify(null, Buffer.concat([Buffer.from('rem0te-action-plan-v1\n'), bytes]), pub, Buffer.from(env.sig, 'base64'));
  return ok ? JSON.parse(bytes.toString('utf8')) : null;
}

// 0.34: a software plan, as the portal builds one from a catalog entry.
const SW = { packageId: '7zip.7zip', version: '24.08', installerSha256: 'e'.repeat(64), scope: 'machine', detection: { kind: 'display_name', name: '7-Zip', match: 'prefix', compare: 'gte', version: '24.08' } };
const swDisplay = { updates: [], deployment: null, software: { name: '7-Zip', publisher: 'Igor Pavlov', hashSource: 'winget_pkgs', manifestSha256: 'f'.repeat(64), entryId: 'entry_7zip_0001', entryRevision: 1 } };
const swTarget = { endpointId: 'ep_frontdesk_a', businessId: BIZ_A, businessName: 'Acme', hostname: 'FRONTDESK', deviceClass: 'WORKSTATION', rustdeskId: '123456789', deviceSecretSha256: 'b'.repeat(64) };
const swPlan = (over = {}) => plan({ action: { id: 'windows.software.install', version: 1 }, params: SW, risk: 'high', display: swDisplay, ...over });

// ── admission: the portal's claims about policy are re-derived ─────────────
// 0.191.6 (sec.r05-cross-business-plan): one plan never spans customers.
// Each target is a well-formed computer of its own business, and an approver
// for both (Olivia, '*') could otherwise approve it: the signer refuses it at
// admission, before any prompt, whichever business comes first.
{
  const tB = { endpointId: 'ep_frontdesk_b', businessId: BIZ_B, businessName: 'Birch', hostname: 'BIRCHDESK', deviceClass: 'WORKSTATION', rustdeskId: '987654321', deviceSecretSha256: 'd'.repeat(64) };
  // A software install, because it may name up to 25 computers: a
  // one-computer action would be refused as too_many_targets first.
  const pa = swPlan();
  const mixed = { ...pa, targets: [pa.targets[0], tB] };
  let rx = await submit(mixed);
  check('cross-business: a plan naming an Acme and a Birch computer is refused (one_business_per_plan)', rx.status >= 400 && rx.body?.error === 'one_business_per_plan', `${rx.status} ${JSON.stringify(rx.body)}`);
  const pb = swPlan({ biz: BIZ_B, customerSignoff: true });
  rx = await submit({ ...pb, targets: [pb.targets[0], { ...pa.targets[0], endpointId: 'ep_frontdesk_a2', rustdeskId: '555666777', deviceSecretSha256: 'e'.repeat(64) }] });
  check('cross-business: the same with the other business first is refused too', rx.status >= 400 && rx.body?.error === 'one_business_per_plan', `${rx.status} ${JSON.stringify(rx.body)}`);
  rx = await j(`${INTERNAL}/internal/v1/plans/${mixed.jobId}`);
  check('cross-business: nothing was stored for the refused plan', rx.status === 404, `${rx.status}`);
  rx = await pubPost(mixed.jobId, '/challenge', { decision: 'approve', role: 'approver' });
  check('cross-business: and no approval prompt can be had for it', rx.status === 404, `${rx.status}`);
}
check('keys document lists one 16-hex kid', keysDoc.schema === 'rem0te-approval-keys/1' && /^[0-9a-f]{16}$/.test(keysDoc.keys[0]?.kid));
for (const [name, p, code] of [
  ['understated risk (server as low)', plan({ deviceClass: 'SERVER', risk: 'low', approvalsRequired: 1 }), 'risk_mismatch'],
  ['understated approvals', plan({ deviceClass: 'SERVER', risk: 'high', approvalsRequired: 1 }), 'too_few_approvals_required'],
  ['customer sign-off dropped for a business that requires it', plan({ biz: BIZ_B, customerSignoff: false }), 'policy_mismatch'],
  ['pre-filled approvers', plan({ approvers: [{ userId: 'user_olivia01', name: 'Olivia', role: 'approver', credentialSha256: 'c'.repeat(64), at: new Date().toISOString() }] }), 'invalid_plan'],
  ['another service', plan({ params: { service: 'WinDefend' } }), null],
  ['a command parameter', plan({ params: { service: 'Spooler', command: 'whoami' } }), null],
  ['an unknown action', plan({ action: { id: 'windows.shell.run', version: 1 } }), null],
  ['window already closed', plan({ hours: -1, window: { notBefore: new Date(Date.now() - 7_200_000).toISOString(), notAfter: new Date(Date.now() - 1000).toISOString() } }), 'window_closed'],
  ['an extra top-level field', { ...plan(), command: 'whoami' }, 'invalid_plan'],
  // 0.32 maintenance actions: high impact on any computer, closed params.
  ['a service restart on a workstation claimed as low risk', plan({ action: { id: 'windows.service.restart', version: 1 }, params: { service: 'wuauserv' } }), 'risk_mismatch'],
  ['a restart of a service off the allowlist (WinDefend)', plan({ action: { id: 'windows.service.restart', version: 1 }, params: { service: 'WinDefend' }, risk: 'high' }), null],
  ['a restart of a service off the allowlist (lsass)', plan({ action: { id: 'windows.service.restart', version: 1 }, params: { service: 'lsass' }, risk: 'high' }), null],
  ['an immediate restart (delay 0)', plan({ action: { id: 'windows.reboot.schedule', version: 1 }, params: { delayMinutes: 0 }, risk: 'high' }), null],
  ['a restart under five minutes', plan({ action: { id: 'windows.reboot.schedule', version: 1 }, params: { delayMinutes: 4 }, risk: 'high' }), null],
  ['a restart with a custom message', plan({ action: { id: 'windows.reboot.schedule', version: 1 }, params: { delayMinutes: 30, message: 'click this link' }, risk: 'high' }), null],
  ['a restart plan with a window over 2 hours', plan({ action: { id: 'windows.reboot.schedule', version: 1 }, params: { delayMinutes: 30 }, risk: 'high', hours: 3 }), null],
  ['a log collection naming a path', plan({ action: { id: 'windows.logs.collect', version: 1 }, params: { log: 'C:\\Windows\\System32\\config\\SAM' }, risk: 'high' }), null],
  ['a restart cancel with parameters', plan({ action: { id: 'windows.reboot.cancel', version: 1 }, params: { all: true }, risk: 'high' }), null],
  // 0.34: an update plan's restart rule is one of two fixed strings, with nothing beside it.
  ...[['always'], ['if_required'], [''], [true], [{ delayMinutes: 5 }]].map(([rb]) => [`an update plan with restart rule ${JSON.stringify(rb)}`, plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: rb }, risk: 'high' }), null]),
  ['an update plan with a restart delay beside the rule', plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: 'if_required_in_window', delayMinutes: 1 }, risk: 'high' }), null],
  ['an update plan with a restart message beside the rule', plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: 'if_required_in_window', message: 'click here' }, risk: 'high' }), null],
  ['an update plan with no restart rule', plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID] }, risk: 'high' }), null],
  // 0.34 software: closed params, charset-checked, high impact, at most 25 computers.
  ['a software install claimed as low risk', swPlan({ risk: 'low', approvalsRequired: 1 }), 'risk_mismatch'],
  ['a software install with one approval', swPlan({ approvalsRequired: 1 }), 'too_few_approvals_required'],
  ['a software install with a shell separator in the package id', swPlan({ params: { ...SW, packageId: '7zip.7zip;calc' } }), null],
  ['a software install whose package id is a flag', swPlan({ params: { ...SW, packageId: '--override.x' } }), null],
  ['a software install whose version is a flag', swPlan({ params: { ...SW, version: '--force' } }), null],
  ['a software install with an upper-case hash', swPlan({ params: { ...SW, installerSha256: SW.installerSha256.toUpperCase() } }), null],
  ['a software install for one user', swPlan({ params: { ...SW, scope: 'user' } }), null],
  ['a software install with installer arguments', swPlan({ params: { ...SW, args: '/S /D=C:\\evil' } }), null],
  ['a software install with no detection rule', swPlan({ params: { packageId: SW.packageId, version: SW.version, installerSha256: SW.installerSha256, scope: 'machine' } }), null],
  ['a software install whose detection file leaves Program Files', swPlan({ params: { ...SW, detection: { kind: 'file_version', base: 'ProgramFiles', file: '..\\Windows\\cmd.exe', compare: 'gte', version: '1' } } }), null],
  ['a software install whose detection runs something', swPlan({ params: { ...SW, detection: { kind: 'script', script: 'Get-Item' } } }), null],
  ['a software uninstall on 26 computers', swPlan({ action: { id: 'windows.software.uninstall', version: 1 }, targets: Array.from({ length: 26 }, (_, i) => ({ ...swTarget, endpointId: `ep_ring_${String(i).padStart(4, '0')}`, rustdeskId: String(100000000 + i) })) }), null],
]) {
  const r = await submit(p);
  check(`admission refuses ${name}`, r.status === 409 && (!code || r.body?.error === code), JSON.stringify(r.body));
}

// ── 0.34: an update plan that restarts in its window is admitted and says so ──
{
  const pu = plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: 'if_required_in_window' }, risk: 'high' });
  const su = await submit(pu);
  check('an update plan with the in-window restart rule (high, two approvals) is admitted', su.status === 201, JSON.stringify(su.body));
  const html = await (await fetch(`${PUBLIC}/approve/${pu.jobId}`)).text();
  check('its approval page says it restarts if required, with the fixed warning, and that this has not run on real Windows',
    /restarting if Windows requires it/.test(html) && /15-minute warning/.test(html) && /not yet run on a real Windows computer/.test(html) && !/never restarting/.test(html));
  const pn = plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: 'never' }, risk: 'high' });
  check('a never-restart update plan is admitted', (await submit(pn)).status === 201);
  check('and its page says never restarting', /never restarting/.test(await (await fetch(`${PUBLIC}/approve/${pn.jobId}`)).text()));
  check('an update plan under-stated as low risk is refused (installs are high on any computer)', (await submit(plan({ action: { id: 'windows.update.install', version: 1 }, params: { updates: [UPD_ID], reboot: 'if_required_in_window' } }))).body?.error === 'risk_mismatch');
}

// ── 0.32: a scheduled restart needs two distinct approvers, even on a workstation ──
{
  const pr = plan({ action: { id: 'windows.reboot.schedule', version: 1 }, params: { delayMinutes: 30 }, risk: 'high', hours: 1.5 });
  const sr = await submit(pr);
  check('a restart schedule (high, two approvals, 90-minute window) is admitted', sr.status === 201, JSON.stringify(sr.body));
  const html2 = await (await fetch(`${PUBLIC}/approve/${pr.jobId}`)).text();
  check('its approval page shows the fixed restart warning and the delay', /closed without saving/.test(html2) && /Your IT support provider has scheduled a restart/.test(html2) && /delayMinutes/.test(html2));
  let d = await decide(pr.jobId, people.olivia);
  check('one approval does not sign a restart on a workstation', d.status === 200 && d.body.status === 'AWAITING_APPROVAL', JSON.stringify(d.body));
  d = await decide(pr.jobId, people.olivia);
  check('the same approver cannot count twice for a restart', d.status === 409, JSON.stringify(d.body));
  d = await decide(pr.jobId, people.quinn);
  const signedPlan = verifyEnvelope(d.body?.envelope ?? (await j(`${INTERNAL}/internal/v1/plans/${pr.jobId}`)).body?.envelope);
  check('a second, different approver signs it; the envelope carries the delay and both approvers',
    d.body?.status === 'SIGNED' && signedPlan?.params?.delayMinutes === 30 && signedPlan.approvers.length === 2, JSON.stringify(d.body).slice(0, 200));
}

// ── 0.34: a software install needs two distinct approvers; the page shows the pin ──
{
  const pr = swPlan();
  const sr = await submit(pr);
  check('a software install (high, two approvals, closed params) is admitted', sr.status === 201, JSON.stringify(sr.body));
  const html3 = await (await fetch(`${PUBLIC}/approve/${pr.jobId}`)).text();
  check('its approval page shows the package, version, pinned SHA-256, where it came from and the detection rule',
    html3.includes('7zip.7zip') && html3.includes('24.08') && html3.includes('e'.repeat(64)) && /read from the winget-pkgs manifest/.test(html3) && /Detection rule/.test(html3) && /Igor Pavlov/.test(html3));
  const pasted = swPlan({ display: { ...swDisplay, software: { ...swDisplay.software, hashSource: 'admin_pasted', manifestSha256: null } } });
  await submit(pasted);
  const html4 = await (await fetch(`${PUBLIC}/approve/${pasted.jobId}`)).text();
  check('a pasted hash is shown as typed in by the catalog\'s editor', /typed in by the catalog(&#39;|')s editor/.test(html4));
  let d = await decide(pr.jobId, people.olivia);
  check('one approval does not sign a software install', d.status === 200 && d.body.status === 'AWAITING_APPROVAL', JSON.stringify(d.body));
  d = await decide(pr.jobId, people.olivia);
  check('the same approver cannot count twice for a software install', d.status === 409, JSON.stringify(d.body));
  d = await decide(pr.jobId, people.quinn);
  const signedPlan = verifyEnvelope(d.body?.envelope ?? (await j(`${INTERNAL}/internal/v1/plans/${pr.jobId}`)).body?.envelope);
  check('a second, different approver signs it; the envelope carries exactly the closed params and both approvers',
    d.body?.status === 'SIGNED' && canonicalJson(signedPlan?.params ?? null) === canonicalJson(SW) && signedPlan.approvers.length === 2, JSON.stringify(d.body).slice(0, 200));
  const ring = swPlan({ action: { id: 'windows.software.uninstall', version: 1 }, targets: Array.from({ length: 25 }, (_, i) => ({ ...swTarget, endpointId: `ep_ring_${String(i).padStart(4, '0')}`, rustdeskId: String(100000000 + i) })) });
  const rr = await submit(ring);
  check('a software uninstall ring of 25 computers is admitted', rr.status === 201, JSON.stringify(rr.body));
}

// ── low risk: one roster approver, not the requester ───────────────────────
const p1 = plan();
const sub1 = await submit(p1);
check('a valid plan is admitted awaiting approval', sub1.status === 201 && sub1.body.status === 'AWAITING_APPROVAL' && sub1.body.approvalUrl === `${ORIGIN}/approve/${p1.jobId}`, JSON.stringify(sub1.body));
check('admission returns the digest the portal computed', sub1.body.digest === core.planDigest(p1));
const resubmit = await submit({ ...p1, reason: 'changed after the fact' });
check('a job id cannot be reused for a different plan', resubmit.status === 409 && resubmit.body.error === 'job_id_reused');

const page = await fetch(`${PUBLIC}/approve/${p1.jobId}`);
const html = await page.text();
check('approval page has a nonce CSP and no framing', /script-src 'nonce-/.test(page.headers.get('content-security-policy') || '') && page.headers.get('x-frame-options') === 'DENY');
check('approval page shows the warning about queued documents', /waiting in the print queue may print immediately/i.test(html) && /cannot be recalled/i.test(html), html.slice(0, 200));
check('approval page shows the digest and the target', html.includes(sub1.body.digest) && html.includes('FRONTDESK') && html.includes('Acme'));

let r = await decide(p1.jobId, people.requester);
check('the requester cannot approve their own plan, even when on the roster', r.status === 403 && r.body.error === 'requester_cannot_approve', JSON.stringify(r.body));
r = await decide(p1.jobId, people.stranger);
check('a passkey not on the roster is refused', r.status === 403 && r.body.error === 'not_authorized');
r = await decide(p1.jobId, people.gone);
check('a disabled roster member is refused', r.status === 403 && r.body.error === 'not_authorized');
r = await decide(p1.jobId, people.birchOnly);
check('an approver for another business is refused', r.status === 403 && r.body.error === 'not_authorized');
r = await decide(p1.jobId, people.olivia, { forge: { origin: 'https://portal.example.com' } });
check('an assertion made for another origin is refused (phishing resistance)', r.status === 403 && /origin/i.test(r.body.message), JSON.stringify(r.body));
r = await decide(p1.jobId, people.olivia, { forge: { rpId: 'portal.example.com' } });
check('an assertion for another RP ID is refused', r.status === 403);
r = await decide(p1.jobId, people.olivia, { forge: { uv: false } });
check('an assertion without user verification is refused', r.status === 403 && /verif/i.test(r.body.message), JSON.stringify(r.body));
r = await decide(p1.jobId, people.olivia, { forge: { challenge: Buffer.from('a-challenge-for-something-else').toString('base64url') } });
check('an assertion over a different challenge is refused', r.status === 403);
r = await pubPost(p1.jobId, '/challenge', { decision: 'approve', role: 'approver' }, 'https://evil.example.com');
check('a cross-origin challenge request is refused', r.status === 403);
r = await pubPost(p1.jobId, '/challenge', { decision: 'approve', role: 'approver' }, null);
check('a challenge request with no Origin is refused', r.status === 403);

// Single use: the challenge is consumed even by a failed attempt.
let c = await pubPost(p1.jobId, '/challenge', { decision: 'approve', role: 'approver' });
await pubPost(p1.jobId, '/decide', { challengeId: c.body.challengeId, assertion: people.stranger.assert(c.body.options, { origin: ORIGIN }) });
r = await pubPost(p1.jobId, '/decide', { challengeId: c.body.challengeId, assertion: people.olivia.assert(c.body.options, { origin: ORIGIN }) });
check('a challenge is single-use, even after a failed attempt', r.status === 409 && r.body.error === 'challenge_used');
// 0.191.6 (sec.r05-challenge-expiry): a prompt expires CHALLENGE_TTL_MS
// (five minutes) after it was issued, and an expired one is refused even with a
// valid passkey assertion from an approver on the roster, and is not consumed
// into an approval. One second short of the limit it still works.
{
  const pe = plan();
  { const se = await submit(pe); check('expiry: a fresh plan for the prompt-expiry checks is admitted', se.status >= 200 && se.status < 300, `${se.status} ${JSON.stringify(se.body)}`); }
  let ce = await pubPost(pe.jobId, '/challenge', { decision: 'approve', role: 'approver' });
  check('expiry: the prompt says it lasts five minutes', ce.body?.options?.timeout === 300_000, JSON.stringify(ce.body?.options?.timeout));
  clockSkewMs = 300_000 + 1_000;
  r = await pubPost(pe.jobId, '/decide', { challengeId: ce.body.challengeId, assertion: people.olivia.assert(ce.body.options, { origin: ORIGIN }) });
  clockSkewMs = 0;
  check('expiry: a prompt used five minutes and a second after it was issued is refused (challenge_expired)', r.status >= 400 && r.body?.error === 'challenge_expired', `${r.status} ${JSON.stringify(r.body)}`);
  let st = await j(`${INTERNAL}/internal/v1/plans/${pe.jobId}`);
  check('expiry: the refused prompt added no approval and signed nothing', st.status === 200 && Array.isArray(st.body?.decisions) && st.body.decisions.length === 0 && st.body?.status === 'AWAITING_APPROVAL', JSON.stringify(st.body?.status));
  ce = await pubPost(pe.jobId, '/challenge', { decision: 'approve', role: 'approver' });
  clockSkewMs = 300_000 - 1_000;
  r = await pubPost(pe.jobId, '/decide', { challengeId: ce.body.challengeId, assertion: people.olivia.assert(ce.body.options, { origin: ORIGIN }) });
  clockSkewMs = 0;
  check('expiry: the same approver with a new prompt used a second before the limit is accepted', r.status === 200, `${r.status} ${JSON.stringify(r.body)}`);
}
// A challenge issued for "reject" cannot carry an approval: its hash names the decision.
c = await pubPost(p1.jobId, '/challenge', { decision: 'reject', role: 'approver' });
const approveChallenge = core.webauthnChallenge({ id: c.body.challengeId, digest: sub1.body.digest, decision: 'approve', role: 'approver' });
r = await pubPost(p1.jobId, '/decide', { challengeId: c.body.challengeId, assertion: people.olivia.assert(c.body.options, { origin: ORIGIN, challenge: approveChallenge }) });
check('the passkey signs over the decision and digest, not just a random id', r.status === 403, JSON.stringify(r.body));
check('the WebAuthn challenge is derived from the plan digest', c.body.options.challenge === core.webauthnChallenge({ id: c.body.challengeId, digest: sub1.body.digest, decision: 'reject', role: 'approver' }));

r = await decide(p1.jobId, people.olivia);
check('one roster approver signs a low-risk workstation plan', r.status === 200 && r.body.status === 'SIGNED', JSON.stringify(r.body));
const st1 = (await j(`${INTERNAL}/internal/v1/plans/${p1.jobId}`)).body;
const signed1 = verifyEnvelope(st1.envelope);
check('the envelope verifies with the published approval key', !!signed1);
check('the signed bytes are the canonical plan', signed1 && Buffer.from(st1.envelope.plan, 'base64').toString('utf8') === canonicalJson(signed1));
check('the signed plan names the approver and their credential, not the requester', signed1?.approvers?.length === 1 && signed1.approvers[0].userId === people.olivia.userId && signed1.approvers[0].credentialSha256 === core.credentialSha256(people.olivia));
check('the signed plan is the admitted plan plus approvals', signed1 && core.planDigest(signed1) === sub1.body.digest);
r = await decide(p1.jobId, people.quinn);
check('a signed plan takes no further decisions', r.status === 409 && r.body.error === 'not_awaiting');
check('the serving process never rewrote the roster', readFileSync(join(dir, 'roster.json'), 'utf8') === rosterBefore);
check('the passkey counter is persisted apart from the roster', existsSync(join(dir, 'counters', `${core.credentialSha256(people.olivia)}.json`)));

// Counter regression: an authenticator clone replays an old counter.
const p1b = plan();
await submit(p1b);
r = await decide(p1b.jobId, people.olivia, { forge: { counterAbs: 1 } });
check('a passkey whose counter went backwards is refused (cloned authenticator)', r.status === 403, JSON.stringify(r.body));

// ── high risk: two distinct approvers ──────────────────────────────────────
const p2 = plan({ deviceClass: 'SERVER' });
await submit(p2);
r = await decide(p2.jobId, people.olivia);
check('a server plan is not signed after one approval', r.status === 200 && r.body.status === 'AWAITING_APPROVAL');
r = await decide(p2.jobId, people.olivia);
check('the same person cannot approve twice', r.status === 409 && r.body.error === 'already_decided');
r = await decide(p2.jobId, people.owen, { role: 'approver' });
check('a customer-only member cannot count as an approver', r.status === 403);
r = await decide(p2.jobId, people.quinn);
check('a second distinct approver signs a server plan', r.status === 200 && r.body.status === 'SIGNED');
const signed2 = verifyEnvelope((await j(`${INTERNAL}/internal/v1/plans/${p2.jobId}`)).body.envelope);
check('the server envelope carries both approvers', signed2?.approvers?.length === 2 && signed2.policy.approvalsRequired === 2);

// ── customer sign-off where policy requires it ─────────────────────────────
const p3 = plan({ biz: BIZ_B, customerSignoff: true });
const sub3 = await submit(p3);
check('a Birch plan with customer sign-off is admitted', sub3.status === 201, JSON.stringify(sub3.body));
r = await decide(p3.jobId, people.birchOnly);
check('an approver alone does not sign when the customer must sign off', r.status === 200 && r.body.status === 'AWAITING_APPROVAL');
r = await decide(p3.jobId, people.owen, { role: 'customer' });
check('Acme\'s owner cannot sign off for Birch', r.status === 403);
const owenAcme = plan({ customerSignoff: false });
// Policy change for Acme: require sign-off, from the operator side.
writeFileSync(join(dir, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: { [BIZ_B]: { customerSignoff: true }, [BIZ_A]: { customerSignoff: true } } }));
r = await submit(owenAcme);
check('a policy change on the signer applies to the next plan, whatever the portal believed', r.status === 409 && r.body.error === 'policy_mismatch');
const p4 = plan({ customerSignoff: true });
await submit(p4);
await decide(p4.jobId, people.olivia);
r = await decide(p4.jobId, people.owen, { role: 'customer' });
check('approver plus a distinct customer sign-off signs', r.status === 200 && r.body.status === 'SIGNED', JSON.stringify(r.body));
const signed4 = verifyEnvelope((await j(`${INTERNAL}/internal/v1/plans/${p4.jobId}`)).body.envelope);
check('the envelope records the customer sign-off role', signed4?.approvers?.some((a) => a.role === 'customer' && a.userId === people.owen.userId));

// ── AI suggestion: same quorum, labelled ───────────────────────────────────
writeFileSync(join(dir, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: { [BIZ_B]: { customerSignoff: true } } }));
const p5 = plan({ origin: { kind: 'ai_suggestion', ticketRef: 'ticket-42' } });
await submit(p5);
const html5 = await (await fetch(`${PUBLIC}/approve/${p5.jobId}`)).text();
check('an AI-suggested plan is labelled as one on the approval page', /AI suggestion/.test(html5) && html5.includes('ticket-42'));
r = await decide(p5.jobId, people.olivia);
check('an AI suggestion still needs a human passkey approval, and gets nothing extra', r.status === 200 && r.body.status === 'SIGNED');

// ── reject, cancel, expiry ─────────────────────────────────────────────────
const p6 = plan();
await submit(p6);
r = await decide(p6.jobId, people.olivia, { decision: 'reject' });
check('a rejection is final', r.status === 200 && r.body.status === 'REJECTED');
r = await decide(p6.jobId, people.quinn);
check('a rejected plan cannot then be approved', r.status === 409);
const p7 = plan();
await submit(p7);
const cancel = await j(`${INTERNAL}/internal/v1/plans/${p7.jobId}/cancel`, { method: 'POST' });
check('the portal can cancel a plan awaiting approval', cancel.body.status === 'CANCELED');
r = await decide(p7.jobId, people.olivia);
check('a canceled plan cannot be approved', r.status === 409);
const cancelSigned = await j(`${INTERNAL}/internal/v1/plans/${p1.jobId}/cancel`, { method: 'POST' });
check('canceling a signed plan does not unsign it (the portal stops delivery instead)', cancelSigned.body.status === 'SIGNED');

// ── 0.34: the script allowlist, and runs against it ────────────────────────
{
  const sr = require(join(dist, 'actions', 'script-run.js'));
  const hex32 = () => randomBytes(16).toString('hex');
  const CONTENT = 'param([Parameter(Mandatory)][string]$Name, [int]$Count = 1)\nfor ($i = 0; $i -lt $Count; $i++) { Write-Output "hello $Name" }\n';
  const DECLS = [
    { name: 'Name', type: 'string', required: true, charset: 'identifier', maxLength: 32 },
    { name: 'Count', type: 'integer', required: false, min: 1, max: 5 },
  ];
  const AUTHOR = { userId: 'user_author01', name: 'Ann (author)' };
  const REVIEWER = { userId: 'user_review01', name: 'Rob (library reviewer)' };
  function proposal({ content = CONTENT, biz = BIZ_A, contributors = [AUTHOR], proposedBy = { userId: people.requester.userId, name: people.requester.name }, ...over } = {}) {
    return {
      allowlistId: hex32(), scriptId: 'scr_' + hex32().slice(0, 12), versionId: 'ver_' + hex32().slice(0, 12), name: 'Say hello', version: 1, description: 'Greets',
      businessId: biz, businessName: biz ? (biz === BIZ_A ? 'Acme' : 'Birch') : null, language: 'powershell', targetOs: 'windows', risk: 'medium',
      parameters: DECLS, contentSha256: sr.sha256Hex(content), content, contributors,
      reviewedBy: { ...REVIEWER, at: new Date().toISOString() }, proposedBy, ...over,
    };
  }
  const propose = (p) => j(`${INTERNAL}/internal/v1/scripts`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proposal: p }) });
  const scrPost = (id, path, b, origin = ORIGIN) => j(`${PUBLIC}/approve/script/${id}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}) }, body: JSON.stringify(b) });
  async function decideScript(id, who, decision = 'approve') {
    const c = await scrPost(id, '/challenge', { decision });
    if (c.status !== 200) return c;
    return scrPost(id, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
  }
  function runPlan(prop, { args = { Name: 'world' }, timeoutMinutes = 5, block, biz = BIZ_A, ...over } = {}) {
    const b = block ?? sr.scriptBlockOf(prop);
    return plan({
      biz, deviceClass: 'WORKSTATION', risk: 'high', approvalsRequired: 2,
      action: { id: 'windows.script.run', version: 1 },
      params: { scriptVersionId: prop.versionId, sha256: b.contentSha256, parameters: args, timeoutMinutes },
      script: b, ...over,
    });
  }

  // Proposal: the signer hashes the content itself.
  const bad = proposal();
  bad.contentSha256 = sr.sha256Hex('Write-Output "something else"');
  let r = await propose(bad);
  check('a proposal whose content does not hash to the named SHA-256 is refused', r.status === 409 && r.body?.error === 'hash_mismatch', JSON.stringify(r.body));
  r = await propose({ ...proposal(), status: 'ACTIVE' });
  check('a proposal cannot carry its own status (strict schema)', r.status === 409 && r.body?.error === 'invalid_script', JSON.stringify(r.body));
  r = await propose(proposal({ contributors: [AUTHOR, REVIEWER] }));
  check('a proposal whose library reviewer is a contributor is refused', r.status === 409 && r.body?.error === 'invalid_script', JSON.stringify(r.body));

  const pa = proposal();
  r = await propose(pa);
  check('a valid proposal is admitted awaiting two approvals, with the signer-computed hash', r.status === 201 && r.body.status === 'AWAITING_APPROVAL' && r.body.contentSha256 === sr.sha256Hex(CONTENT) && r.body.approvalUrl === `${ORIGIN}/approve/script/${pa.allowlistId}`, JSON.stringify(r.body));
  r = await propose(pa);
  check('the same proposal again returns the same entry', r.status === 201 && r.body.id === pa.allowlistId);
  r = await propose({ ...pa, content: CONTENT + '# edited\n', contentSha256: sr.sha256Hex(CONTENT + '# edited\n') });
  check('the portal cannot edit an entry by re-proposing under its id', r.status === 409 && r.body?.error === 'script_id_reused', JSON.stringify(r.body));
  for (const [m, path] of [['POST', '/approve'], ['POST', '/activate'], ['PUT', ''], ['PATCH', ''], ['DELETE', '']]) {
    r = await j(`${INTERNAL}/internal/v1/scripts/${pa.allowlistId}${path}`, { method: m, headers: { 'content-type': 'application/json' }, body: m === 'DELETE' ? undefined : JSON.stringify({ status: 'ACTIVE' }) });
    check(`the internal listener has no ${m} ${path || '/'} that changes an entry`, r.status === 405 || r.status === 404, `${r.status}`);
  }
  check('nothing on the internal listener activated it', (await j(`${INTERNAL}/internal/v1/scripts/${pa.allowlistId}`)).body.status === 'AWAITING_APPROVAL');

  const pageRes = await fetch(`${PUBLIC}/approve/script/${pa.allowlistId}`);
  const spage = await pageRes.text();
  check('the allowlist page shows the content and the signer-computed hash, under a nonce CSP',
    spage.includes('hello $Name') && spage.includes(sr.sha256Hex(CONTENT)) && /script-src 'nonce-/.test(pageRes.headers.get('content-security-policy') || ''), spage.slice(0, 200));

  // A run before the entry is ACTIVE.
  r = await submit(runPlan(pa));
  check('a run of a script awaiting allowlist approval is refused', r.status === 409 && r.body?.error === 'script_not_allowlisted', JSON.stringify(r.body));
  r = await submit(runPlan(proposal()));
  check('a run of a script never proposed is refused', r.status === 409 && r.body?.error === 'script_not_allowlisted', JSON.stringify(r.body));

  r = await decideScript(pa.allowlistId, people.requester);
  check('the proposer cannot approve the allowlist entry', r.status === 403 && r.body?.error === 'requester_cannot_approve', JSON.stringify(r.body));
  r = await decideScript(pa.allowlistId, people.birchOnly);
  check('an approver for another business cannot approve the entry', r.status === 403 && r.body?.error === 'not_authorized', JSON.stringify(r.body));
  r = await scrPost(pa.allowlistId, '/challenge', { decision: 'approve' }, 'https://evil.example.com');
  check('a cross-origin allowlist challenge is refused', r.status === 403);
  r = await decideScript(pa.allowlistId, people.olivia);
  check('one approval does not add a script to the allowlist', r.status === 200 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  r = await decideScript(pa.allowlistId, people.olivia);
  check('the same approver cannot count twice for an allowlist entry', r.status === 409, JSON.stringify(r.body));
  r = await decideScript(pa.allowlistId, people.quinn);
  check('a second, different approver makes the entry ACTIVE', r.status === 200 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  check('the entry is on disk in the signer\'s own directory', existsSync(join(dir, 'scripts', `${pa.allowlistId}.json`)));

  // Contributors cannot approve the entry.
  const pc = proposal({ contributors: [{ userId: people.quinn.userId, name: people.quinn.name }] });
  await propose(pc);
  r = await decideScript(pc.allowlistId, people.quinn);
  check('a contributor cannot approve the allowlist entry for their own script', r.status >= 400 && r.body?.error === 'contributor_cannot_approve', JSON.stringify(r.body));

  // A global script needs approvers for every business.
  const pg = proposal({ biz: null });
  await propose(pg);
  r = await decideScript(pg.allowlistId, people.quinn);
  check('an approver for one business cannot add a global script', r.status === 403 && r.body?.error === 'not_authorized', JSON.stringify(r.body));

  // Runs of the ACTIVE entry.
  for (const [name, p, code] of [
    ['a block that is not the allowlisted one (contributors dropped)', runPlan(pa, { block: { ...sr.scriptBlockOf(pa), contributors: ['user_someone1'] } }), 'script_mismatch'],
    ['a block with a hash for other content', runPlan(pa, { block: (() => { const b = sr.scriptBlockOf(pa); const h = sr.sha256Hex('other'); return { ...b, contentSha256: h, definitionSha256: sr.definitionSha256({ ...b, contentSha256: h }) }; })() }), null],
    ['parameters widened in the block', runPlan(pa, { block: (() => { const b = sr.scriptBlockOf(pa); const parameters = [{ ...DECLS[0], charset: 'safe_text' }, DECLS[1]]; return { ...b, parameters, definitionSha256: sr.definitionSha256({ ...b, parameters }) }; })() }), 'script_mismatch'],
    ['an argument outside its charset (injection)', runPlan(pa, { args: { Name: 'x"; Remove-Item C:\\ -Recurse; "' } }), 'arguments_not_allowed'],
    ['an undeclared argument', runPlan(pa, { args: { Name: 'world', Command: 'whoami' } }), 'arguments_not_allowed'],
    ['a missing required argument', runPlan(pa, { args: { Count: 2 } }), 'arguments_not_allowed'],
    ['an integer passed as a string', runPlan(pa, { args: { Name: 'world', Count: '2' } }), null],
    ['an integer out of range', runPlan(pa, { args: { Name: 'world', Count: 99 } }), 'arguments_not_allowed'],
    ['a timeout off the list', runPlan(pa, { timeoutMinutes: 45 }), null],
    ['a business script on another business\'s computer', runPlan(pa, { biz: BIZ_B }), null],
    ['a run claimed as low risk with one approver', runPlan(pa, { risk: 'low', approvalsRequired: 1 }), 'risk_mismatch'],
    ['a run with no script block', (() => { const p = runPlan(pa); delete p.script; return p; })(), null],
    ['a script block on another action', plan({ script: sr.scriptBlockOf(pa) }), null],
  ]) {
    r = await submit(p);
    check(`a script run is refused for ${name}`, r.status === 409 && (!code || r.body?.error === code), JSON.stringify(r.body));
  }

  const run1 = runPlan(pa, { args: { Name: 'world', Count: 2 } });
  r = await submit(run1);
  check('a run of the ACTIVE entry with conforming arguments is admitted', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  const rhtml = await (await fetch(`${PUBLIC}/approve/${run1.jobId}`)).text();
  check('the run approval page shows the script content from the signer\'s allowlist and its hash', rhtml.includes('hello $Name') && rhtml.includes(sr.sha256Hex(CONTENT)) && /SYSTEM/.test(rhtml));
  r = await decide(run1.jobId, people.olivia);
  check('one approval does not sign a script run', r.status === 200 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  r = await decide(run1.jobId, people.quinn);
  const signedRun = verifyEnvelope(r.body?.envelope ?? (await j(`${INTERNAL}/internal/v1/plans/${run1.jobId}`)).body?.envelope);
  check('two distinct approvers sign it; the envelope carries the script block, its hash and the arguments',
    r.body?.status === 'SIGNED' && signedRun?.script?.contentSha256 === sr.sha256Hex(CONTENT) && signedRun.params.parameters.Count === 2 && signedRun.script.contributors[0] === AUTHOR.userId && signedRun.approvers.length === 2, JSON.stringify(r.body).slice(0, 200));

  // A contributor cannot approve a run of their script.
  const pq = proposal({ content: CONTENT + '# quinn\'s copy\n', contributors: [{ userId: people.quinn.userId, name: people.quinn.name }], proposedBy: { userId: 'user_portal01', name: 'Portal' } });
  await propose(pq);
  await decideScript(pq.allowlistId, people.olivia);
  r = await decideScript(pq.allowlistId, people.requester);
  check('(an entry for quinn\'s script is ACTIVE)', r.body?.status === 'ACTIVE', JSON.stringify(r.body));
  const run2 = runPlan(pq);
  await submit(run2);
  r = await decide(run2.jobId, people.quinn);
  check('the script\'s author cannot approve a run of it (SAME_PERSON)', r.status >= 400 && r.body?.error === 'contributor_cannot_approve', JSON.stringify(r.body));

  // Revocation is one-way.
  const run3 = runPlan(pa);
  await submit(run3);
  await decide(run3.jobId, people.olivia);
  r = await j(`${INTERNAL}/internal/v1/scripts/${pa.allowlistId}/revoke`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}) });
  check('a revocation needs a reason', r.status === 409 || r.status === 400, `${r.status}`);
  r = await j(`${INTERNAL}/internal/v1/scripts/${pa.allowlistId}/revoke`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reason: 'found a bug' }) });
  check('the portal can revoke an entry', r.status === 200 && r.body.status === 'REVOKED', JSON.stringify(r.body));
  r = await decide(run3.jobId, people.quinn);
  check('a run admitted before the revocation is not signed after it', r.status === 409 && r.body?.error === 'script_revoked', JSON.stringify(r.body));
  r = await submit(runPlan(pa));
  check('a new run of a revoked script is refused', r.status === 409 && r.body?.error === 'script_revoked', JSON.stringify(r.body));
  r = await propose(proposal());
  check('the same content cannot be proposed again under a new id after revocation', r.status === 409 && r.body?.error === 'script_revoked', JSON.stringify(r.body));
  check('the revocation is a write-once file keyed by content hash', existsSync(join(dir, 'script-revocations', `${sr.sha256Hex(CONTENT)}.json`)));
  r = await scrPost(pa.allowlistId, '/challenge', { decision: 'approve' });
  check('a revoked entry takes no further decisions', r.status === 409 && r.body?.error === 'not_awaiting', JSON.stringify(r.body));
  check('the run that was already signed stays signed (the portal stops delivery; the agent re-checks the hash)', (await j(`${INTERNAL}/internal/v1/plans/${run1.jobId}`)).body.status === 'SIGNED');

  // The CLI lists and revokes, from the signer's host.
  const cliS = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir } });
  let o = cliS(['script', 'list']);
  check('`script list` shows each entry with its status and hash', o.status === 0 && o.stdout.includes(pq.allowlistId) && /REVOKED/.test(o.stdout) && /ACTIVE/.test(o.stdout) && o.stdout.includes(sr.sha256Hex(CONTENT)), o.stderr || o.stdout.slice(0, 300));
  o = cliS(['script', 'revoke', '--id', pq.allowlistId, '--reason', 'operator test']);
  check('`script revoke` on the signer host revokes', o.status === 0 && JSON.parse(readFileSync(join(dir, 'scripts', `${pq.allowlistId}.json`), 'utf8')) && (await j(`${INTERNAL}/internal/v1/scripts/${pq.allowlistId}`)).body.status === 'REVOKED', o.stderr);
}

// ── 0.36: the signed revocation statement and software revocation ─────────
{
  const post = (path, body) => j(`${INTERNAL}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const pubOf = (kid) => { const k = keysDoc.keys.find((x) => x.kid === kid); return k ? createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(k.ed25519, 'base64')]), format: 'der', type: 'spki' }) : null; };
  const statement = async () => {
    const r = await j(`${INTERNAL}/internal/v1/revocations`);
    const st = r.status === 200 ? core.verifyRevocations(r.body, { kid: r.body.kid, publicKey: pubOf(r.body.kid) }) : null;
    return { r, st };
  };
  const t0 = Date.now();
  let { r, st } = await statement();
  const revokedScripts = readdirSync(join(dir, 'script-revocations')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort();
  check('GET /internal/v1/revocations: an envelope signed with the job-approval key (kid from keys.json)', r.status === 200 && r.body.schema === 'rem0te-revocations-envelope/1' && r.body.kid === keysDoc.keys[0].kid && !!st, JSON.stringify(r.body).slice(0, 200));
  check('it lists every revoked script content hash, and seq counts them', st && st.schema === 'rem0te-revocations/1' && JSON.stringify(st.scripts) === JSON.stringify(revokedScripts) && revokedScripts.length >= 2 && st.software.length === 0 && st.seq === revokedScripts.length, JSON.stringify(st));
  check('asOf is this process\'s clock, now', st && Math.abs(Date.parse(st.asOf) - t0) < 5000, st?.asOf);
  {
    const bytes = Buffer.from(r.body.statement, 'base64');
    const asPlan = verify(null, Buffer.concat([Buffer.from('rem0te-action-plan-v1\n'), bytes]), pubOf(r.body.kid), Buffer.from(r.body.sig, 'base64'));
    const asRev = verify(null, Buffer.concat([Buffer.from('rem0te-revocations-v1\n'), bytes]), pubOf(r.body.kid), Buffer.from(r.body.sig, 'base64'));
    check('it is signed under its own domain prefix: never valid as a plan signature', asRev && !asPlan);
    const forged = { ...r.body, statement: Buffer.from(JSON.stringify({ ...st, scripts: [], seq: 0 })).toString('base64') };
    check('an edited statement (revocations dropped) does not verify', core.verifyRevocations(forged, { kid: r.body.kid, publicKey: pubOf(r.body.kid) }) === null);
    const other = generateKeyPairSync('ed25519').publicKey;
    check('nor under another key', core.verifyRevocations(r.body, { kid: r.body.kid, publicKey: other }) === null);
  }
  const seq0 = st.seq, asOf0 = st.asOf;

  // A software plan must name its catalog entry.
  const bare = swPlan({ display: { updates: [], deployment: null } });
  r = await submit(bare);
  check('a software plan that names no catalog entry is refused (software_entry_missing)', r.status === 409 && r.body?.error === 'software_entry_missing', JSON.stringify(r.body));
  // An install half-approved before its entry is revoked.
  const halfDisplay = { ...swDisplay, software: { ...swDisplay.software, entryId: 'entry_half_0001' } };
  const half = swPlan({ display: halfDisplay });
  r = await submit(half);
  const d1 = await decide(half.jobId, people.olivia);
  check('(an install from entry_half_0001 is admitted and approved once)', r.status === 201 && d1.body?.status === 'AWAITING_APPROVAL', JSON.stringify([r.body, d1.body]));
  r = await post('/internal/v1/software/entry_half_0001/revoke', {});
  check('a software revocation needs a reason', r.status === 409 && r.body?.error === 'bad_request', JSON.stringify(r.body));
  r = await post('/internal/v1/software/..%2Fpolicy/revoke', { reason: 'path games' });
  check('an id that is not a catalog entry id → 404', r.status === 404, JSON.stringify(r.body));
  r = await post('/internal/v1/software/entry_half_0001/revoke', { reason: 'archived: vendor withdrew 24.08' });
  check('the portal can revoke a software catalog entry', r.status === 200 && r.body.status === 'REVOKED' && !!r.body.revokedAt, JSON.stringify(r.body));
  const firstAt = r.body.revokedAt;
  r = await post('/internal/v1/software/entry_half_0001/revoke', { reason: 'again' });
  check('revoking again changes nothing: the first revocation stands', r.status === 200 && r.body.revokedAt === firstAt && JSON.parse(readFileSync(join(dir, 'software-revocations', 'entry_half_0001.json'), 'utf8')).reason === 'archived: vendor withdrew 24.08');
  r = await decide(half.jobId, people.quinn);
  check('an install approved halfway before the revocation is not signed after it (software_revoked)', r.status === 409 && r.body?.error === 'software_revoked', JSON.stringify(r.body));
  r = await submit(swPlan({ display: halfDisplay }));
  check('a new install from the revoked entry is refused at admission', r.status === 409 && r.body?.error === 'software_revoked', JSON.stringify(r.body));
  const un = swPlan({ action: { id: 'windows.software.uninstall', version: 1 }, display: halfDisplay });
  r = await submit(un);
  check('an uninstall from it is still admitted (removing a withdrawn package is what an archive is for)', r.status === 201, JSON.stringify(r.body));

  ({ st } = await statement());
  check('the next statement lists the entry, seq up by one, asOf later', st && st.software.includes('entry_half_0001') && st.seq === seq0 + 1 && Date.parse(st.asOf) >= Date.parse(asOf0), JSON.stringify(st));
  // Nothing on disk can shrink it: a revocation file that disappears stays published.
  const victim = join(dir, 'script-revocations', `${revokedScripts[0]}.json`);
  const kept = readFileSync(victim, 'utf8');
  rmSync(victim);
  ({ st } = await statement());
  check('a revocation file removed from disk is still in the statement (revocations.json only grows)', st && st.scripts.includes(revokedScripts[0]) && st.seq === seq0 + 1, JSON.stringify(st));
  writeFileSync(victim, kept, { mode: 0o600 });
  r = await j(`${INTERNAL}/internal/v1/capabilities`);
  check('capabilities say the signer publishes revocations', r.body?.revocations === 1, JSON.stringify(r.body));
  check('capabilities say the signer signs policies that never expire (0.63)', r.body?.neverExpires === 1, JSON.stringify(r.body));

  // The CLI, on the signer's host: entries archived before 0.36 are revoked here.
  const cliR = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir } });
  let o = cliR(['software', 'revoke', '--entry', 'entry_old_00001']);
  check('`software revoke` needs a reason', o.status !== 0);
  o = cliR(['software', 'revoke', '--entry', 'entry_old_00001', '--reason', 'archived in 0.35']);
  check('`software revoke` revokes an entry archived before 0.36', o.status === 0 && existsSync(join(dir, 'software-revocations', 'entry_old_00001.json')), o.stderr);
  o = cliR(['software', 'revoke', '--entry', 'entry_old_00001', '--reason', 'twice']);
  check('and refuses to do it twice', o.status !== 0);
  o = cliR(['software', 'list']);
  check('`software list` shows both, with who revoked them', o.status === 0 && /entry_half_0001 {2}revoked .* by portal/.test(o.stdout) && /entry_old_00001 {2}revoked .* by operator/.test(o.stdout), o.stdout);
  o = cliR(['revocations', 'show']);
  const shown = o.status === 0 ? JSON.parse(o.stdout) : null;
  check('`revocations show` prints what the next statement will list', shown?.seq === seq0 + 2 && shown.software.includes('entry_old_00001') && shown.kid === keysDoc.keys[0].kid, o.stdout + o.stderr);
}

// ── 0.116 (§110): retries the approvers allow, signed without asking again ──
{
  const R = require(join(dist, 'actions', 'retry.js'));
  const A = { max: 2, withinHours: 24 };
  const caps = (await j(`${INTERNAL}/internal/v1/capabilities`)).body;
  check('retry: the signer says it supports retries', caps?.retries === 1, JSON.stringify(caps));
  const submitR = (p, retry) => j(`${INTERNAL}/internal/v1/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: p, retry }) });
  const retryPost = (parentId, p) => j(`${INTERNAL}/internal/v1/plans/${parentId}/retries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: p }) });
  const again = (parent, over = {}) => ({ ...parent, jobId: jobId(), createdAt: new Date().toISOString(), window: { notBefore: new Date().toISOString(), notAfter: new Date(Date.now() + 2 * 3_600_000).toISOString() }, ...over });

  let x = await submitR(plan(), { max: 3, withinHours: 24 });
  check('retry: more than two retries is refused', x.status >= 400 && x.body.error === 'invalid_retry', JSON.stringify(x.body));
  x = await submitR(plan(), { max: 2, withinHours: 48 });
  check('retry: a longer horizon is refused', x.body?.error === 'invalid_retry');
  x = await submitR(plan(), { max: 2, withinHours: 24, extra: 1 });
  check('retry: an unknown field in the allowance is refused', x.body?.error === 'invalid_retry');
  x = await submitR(plan({ requestedBy: { userId: people.requester.userId, name: people.requester.name, via: 'clientst0r' } }), A);
  check('retry: a ClientSt0r request cannot allow retries', x.body?.error === 'retry_not_allowed', JSON.stringify(x.body));
  const code = (f) => { try { f(); return null; } catch (e) { return e.code; } };
  check('retry: a scheduled restart is never retried (not safe to repeat)', code(() => core.admitRetryAllowance({ action: { id: 'windows.reboot.schedule', version: 1 }, requestedBy: { via: 'portal' } }, A)) === 'retry_not_allowed');
  check('retry: a script run is never retried', code(() => core.admitRetryAllowance({ action: { id: 'windows.script.run', version: 1 }, requestedBy: { via: 'portal' } }, A)) === 'retry_not_allowed');
  check('retry: no allowance is no allowance', core.admitRetryAllowance(plan(), undefined) === null && core.admitRetryAllowance(plan(), null) === null);

  const pr = plan();
  x = await submitR(pr, A);
  check('retry: a safe action is admitted with its allowance, echoed back', x.status === 201 && JSON.stringify(x.body.retry) === JSON.stringify(A), JSON.stringify(x.body));
  const prDigest = x.body.digest;
  x = await submitR(pr, { max: 1, withinHours: 24 });
  check('retry: the same job with a different allowance is a different proposal', x.status === 409 && x.body.error === 'job_id_reused');
  x = await submitR(pr, undefined);
  check('retry: the same job without its allowance is a different proposal', x.status === 409 && x.body.error === 'job_id_reused');
  x = await submitR(pr, A);
  check('retry: the same proposal again is the same job', x.status === 201 && x.body.jobId === pr.jobId);
  const rhtml = await (await fetch(`${PUBLIC}/approve/${pr.jobId}`)).text();
  check('retry: the approval page tells the approvers what they allow', /data-retry="2"/.test(rhtml) && /up to 2 times on each computer/.test(rhtml) && /without asking you again/.test(rhtml) && /bound to the digest above and to the retries allowed/.test(rhtml));
  const plainHtml = await (await fetch(`${PUBLIC}/approve/${p1.jobId}`)).text();
  check('retry: a job without retries says nothing about them', !/data-retry=/.test(plainHtml) && !/retries allowed/.test(plainHtml));

  let c = await pubPost(pr.jobId, '/challenge', { decision: 'approve', role: 'approver' });
  check('retry: the passkey challenge covers the allowance, not the plan digest alone',
    c.body.options.challenge === core.webauthnChallenge({ id: c.body.challengeId, digest: R.retryApprovalDigest(prDigest, A), decision: 'approve', role: 'approver' })
      && c.body.options.challenge !== core.webauthnChallenge({ id: c.body.challengeId, digest: prDigest, decision: 'approve', role: 'approver' }));
  const plainChallenge = core.webauthnChallenge({ id: c.body.challengeId, digest: prDigest, decision: 'approve', role: 'approver' });
  x = await pubPost(pr.jobId, '/decide', { challengeId: c.body.challengeId, assertion: people.olivia.assert(c.body.options, { origin: ORIGIN, challenge: plainChallenge }) });
  check('retry: an approval signed over the plan alone does not count', x.status === 403, JSON.stringify(x.body));

  const early = await retryPost(pr.jobId, again(pr));
  check('retry: nothing is retried before the job is approved', early.status === 409 && early.body.error === 'retry_not_allowed', JSON.stringify(early.body));
  x = await decide(pr.jobId, people.olivia);
  check('retry: the job with an allowance is approved as usual', x.status === 200 && x.body.status === 'SIGNED', JSON.stringify(x.body));

  check('retry (pure): different parameters are refused', R.retryPlanProblem(pr, A, again(pr, { params: { service: 'W32Time' } }), () => 0, new Date())?.code === 'retry_mismatch');
  check('retry (pure): a different action is refused', R.retryPlanProblem(pr, A, again(pr, { action: { id: 'windows.service.restart', version: 1 } }), () => 0, new Date())?.code === 'retry_mismatch');
  check('retry (pure): what the approvers were shown cannot change', R.retryPlanProblem(pr, A, again(pr, { display: { updates: [] } }), () => 0, new Date())?.code === 'retry_mismatch');
  x = await retryPost(pr.jobId, again(pr, { reason: 'something else' }));
  check('retry: a different reason is refused', x.body?.error === 'retry_mismatch');
  x = await retryPost(pr.jobId, again(pr, { requestedBy: { userId: people.olivia.userId, name: people.olivia.name, via: 'portal' } }));
  check('retry: a different requester is refused', x.body?.error === 'retry_mismatch');
  x = await retryPost(pr.jobId, again(pr, { targets: [{ ...pr.targets[0], endpointId: 'ep_other_0001', hostname: 'OTHER' }] }));
  check('retry: a computer the approvers did not approve is refused', x.body?.error === 'retry_target_not_in_plan', JSON.stringify(x.body));
  x = await retryPost(pr.jobId, again(pr, { targets: [{ ...pr.targets[0], deviceSecretSha256: 'c'.repeat(64) }] }));
  check('retry: the approved computer with another identity is refused', x.body?.error === 'retry_target_changed');
  x = await retryPost(pr.jobId, again(pr, { window: { notBefore: new Date().toISOString(), notAfter: new Date(Date.now() + 6 * 3_600_000).toISOString() } }));
  check('retry: a window longer than the approved one is refused', x.body?.error === 'retry_window', JSON.stringify(x.body));
  x = await retryPost(pr.jobId, again(pr, { window: { notBefore: new Date(Date.now() + 3_600_000).toISOString(), notAfter: new Date(Date.now() + 2 * 3_600_000).toISOString() } }));
  check('retry: a window that opens later than now is refused', x.body?.error === 'retry_window');

  const r1 = again(pr);
  x = await retryPost(pr.jobId, r1);
  check('retry: the same plan again is signed at once, with the approvals of the job it retries', x.status === 201 && x.body.status === 'SIGNED' && x.body.retryOf === pr.jobId && x.body.digest === core.planDigest(r1), JSON.stringify(x.body));
  const rs = (await j(`${INTERNAL}/internal/v1/plans/${r1.jobId}`)).body;
  const rsigned = verifyEnvelope(rs.envelope);
  check('retry: its envelope verifies and names the original approver', !!rsigned && rsigned.approvers.length === 1 && rsigned.approvers[0].userId === people.olivia.userId && rsigned.jobId === r1.jobId);
  x = await retryPost(pr.jobId, r1);
  check('retry: the same retry asked twice is the same job, not a second retry', x.status === 201 && x.body.jobId === r1.jobId);
  x = await retryPost(r1.jobId, again(pr));
  check('retry: a retry allows no retries of its own', x.body?.error === 'retry_not_allowed');
  x = await retryPost(pr.jobId, again(pr));
  check('retry: the second retry is signed', x.status === 201 && x.body.status === 'SIGNED');
  x = await retryPost(pr.jobId, again(pr));
  check('retry: a third retry of the same computer is refused', x.body?.error === 'retry_limit', JSON.stringify(x.body));
  const view = (await j(`${INTERNAL}/internal/v1/plans/${pr.jobId}`)).body;
  check('retry: the job records what was signed under it', view.retries?.length === 2 && JSON.stringify(view.retry) === JSON.stringify(A), JSON.stringify(view.retries));
  x = await retryPost(p1.jobId, again(p1));
  check('retry: a job approved without retries is never retried', x.body?.error === 'retry_not_allowed');

  // Pure: an approver removed from the roster since approves nothing more.
  const parent = { jobId: pr.jobId, status: 'SIGNED', plan: pr, digest: prDigest, retry: A, envelope: { schema: 'x', kid: 'x', plan: 'x', sig: 'x' }, createdAt: '', updatedAt: '',
    decisions: [{ userId: people.olivia.userId, name: people.olivia.name, credentialSha256: core.credentialSha256(people.olivia), role: 'approver', decision: 'approve', at: new Date().toISOString() }] };
  const rp = again(pr);
  const k = { key: privateKey, kid: 'unit' };
  const without = { members: [member(people.quinn, [BIZ_A])] };
  check('retry (pure): an approver no longer on the roster voids the allowance', code(() => core.signRetry(JSON.parse(JSON.stringify(parent)), rp, core.planDigest(rp), without, k, new Date())) === 'approver_removed');
  const disabled = { members: [member(people.olivia, ['*'], [], { disabled: true })] };
  check('retry (pure): a disabled approver voids it too', code(() => core.signRetry(JSON.parse(JSON.stringify(parent)), rp, core.planDigest(rp), disabled, k, new Date())) === 'approver_removed');
  const p0 = JSON.parse(JSON.stringify(parent));
  const signedR = core.signRetry(p0, rp, core.planDigest(rp), { members: [member(people.olivia, ['*'])] }, k, new Date());
  check('retry (pure): with the approver still there it is signed and recorded on the job it retries', signedR.status === 'SIGNED' && signedR.retryOf === pr.jobId && p0.retries.length === 1);
  check('retry (pure): approvalDigest is the plan digest without retries', core.approvalDigest({ digest: 'd', retry: undefined }) === 'd' && core.approvalDigest({ digest: 'd', retry: A }) === R.retryApprovalDigest('d', A));
}

// ── restart: state survives, a used challenge stays used ───────────────────
const p8 = plan();
await submit(p8);
const c8 = await pubPost(p8.jobId, '/challenge', { decision: 'approve', role: 'approver' });
const a8 = people.olivia.assert(c8.body.options, { origin: ORIGIN });
r = await pubPost(p8.jobId, '/decide', { challengeId: c8.body.challengeId, assertion: a8 });
check('the decision before the restart is accepted', r.status === 200, `${r.status} ${JSON.stringify(r.body)}`);
// ── 0.304 (pm.linux-schedule-signer-window): signed Linux maintenance schedules ──
// The schedule is approved here by the patch policy's quorum; a plan asked for
// under it is admitted only inside the signed window, and still needs its approvers.
{
  const LS = require(join(dist, 'actions', 'linux-schedule-doc.js'));
  const h = new Date().getUTCHours();
  const hh = (x) => `${String(((x % 24) + 24) % 24).padStart(2, '0')}:00`;
  // Every day from an hour before now to three hours after (UTC): now is always inside.
  const daily = { kind: 'daily', start: hh(h - 1), end: hh(h + 3) };
  const sched = (over = {}) => ({
    schema: 'rem0te-linux-maintenance/1', timezone: 'UTC', scan: daily, download: null, install: null, reboot: daily,
    excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 0, backoffMinutes: 5 }, jitterMinutes: 0, maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null, ...over,
  });
  const lsDoc = (over = {}) => ({
    schema: 'rem0te-linux-schedule/1', scheduleId: randomBytes(16).toString('hex'), businessId: BIZ_A, businessName: 'Acme', policyId: 'lmpol_00000001', revision: 1,
    name: 'Weeknights', schedule: sched(), zones: ['UTC'], createdBy: { userId: people.requester.userId, name: people.requester.name }, reason: 'Linux maintenance policy "Weeknights", revision 1.',
    createdAt: new Date().toISOString(), ...over,
  });
  const lsPost = (path, body) => j(`${INTERNAL}/internal/v1/linux-schedules${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const lsDecide = async (id, who, decision = 'approve') => {
    const c = await j(`${PUBLIC}/approve/linux-schedule/${id}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision, role: 'approver' }) });
    if (c.status !== 200) return c;
    return j(`${PUBLIC}/approve/linux-schedule/${id}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) }) });
  };
  const lt = { endpointId: 'ep_linux_web01', businessId: BIZ_A, businessName: 'Acme', hostname: 'web01', deviceClass: 'SERVER', rustdeskId: '', managementId: `rm-${'a'.repeat(32)}`, deviceSecretSha256: 'c'.repeat(64) };
  const REBOOT = { id: 'linux.reboot', version: 1 }, RB_PARAMS = { basis: 'required', graceMinutes: 5, ignoreSessions: false, expectedKernel: null, requiredUnits: [] };
  const lplan = ({ action = REBOOT, params = RB_PARAMS, nb = Date.now() - 60_000, na = Date.now() + 3_600_000, risk = 'high' } = {}) => ({
    schema: 'rem0te-action-plan/1', jobId: jobId(), action, artifact: { target: 'linux/amd64/rem0te-linux-worker', sha256: AGENT_SHA }, params, targets: [lt],
    requestedBy: { userId: people.requester.userId, name: people.requester.name, via: 'portal' }, origin: { kind: 'technician', ticketRef: null },
    reason: 'Linux maintenance policy "Weeknights", reboot window; inside its signed window', policy: { risk, approvalsRequired: risk === 'high' ? 2 : 1, customerSignoff: false },
    window: { notBefore: new Date(nb).toISOString(), notAfter: new Date(na).toISOString() }, createdAt: new Date().toISOString(), approvers: [], signedAt: null,
  });
  const caps = await j(`${INTERNAL}/internal/v1/capabilities`);
  check('linux-schedule: the signer says it holds Linux maintenance schedules (linuxSchedules: 1)', caps.body?.linuxSchedules === 1);
  const doc = lsDoc();
  let r = await lsPost('', { schedule: doc });
  check('linux-schedule: a schedule is admitted, awaiting approval, with its own approval page URL', r.status === 201 && r.body.status === 'AWAITING_APPROVAL' && r.body.digest === LS.linuxScheduleDigest(doc) && r.body.approvalUrl.endsWith(`/approve/linux-schedule/${doc.scheduleId}`), JSON.stringify(r.body));
  const under = (p, over = {}) => lsPost(`/${doc.scheduleId}/plans`, { plan: p, scheduleDigest: LS.linuxScheduleDigest(doc), phase: 'reboot', zone: 'UTC', ...over });
  r = await under(lplan());
  check('linux-schedule: nothing is admitted under it before two approvers approve (schedule_not_active)', r.status === 409 && r.body?.error === 'schedule_not_active', JSON.stringify(r.body));
  const page = await (await fetch(`${PUBLIC}/approve/linux-schedule/${doc.scheduleId}`)).text();
  check('linux-schedule: its page is the signer\'s, names the windows and zone, and says plans still need their approvers', /Linux maintenance schedule: Weeknights/.test(page) && /Reboot when required: Every day/.test(page) && /UTC/.test(page) && /still needs its own approvers/.test(page));
  r = await lsDecide(doc.scheduleId, people.requester);
  check('linux-schedule: the person who proposed it cannot approve it', r.status >= 400 && r.body?.error === 'requester_cannot_approve', JSON.stringify(r.body));
  r = await lsDecide(doc.scheduleId, people.olivia);
  check('linux-schedule: one approval is not enough (two, as a patch policy)', r.status === 200 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  r = await lsDecide(doc.scheduleId, people.olivia);
  check('linux-schedule: the same person cannot approve twice', r.status >= 400, JSON.stringify(r.body));
  r = await lsDecide(doc.scheduleId, people.birchOnly);
  check('linux-schedule: an approver for another business cannot approve it', r.status >= 400 && r.body?.error === 'not_authorized', JSON.stringify(r.body));
  r = await lsDecide(doc.scheduleId, people.quinn);
  check('linux-schedule: a second approver makes it active', r.status === 200 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  const pin = lplan();
  r = await under(pin);
  check('linux-schedule: a reboot plan wholly inside the signed reboot window is admitted, and still awaits its approvers (not signed by the schedule)', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  const jobPage = await (await fetch(`${PUBLIC}/approve/${pin.jobId}`)).text();
  check('linux-schedule: the plan\'s own page says it is inside the signed window and still needs approval', /Maintenance window/.test(jobPage) && /Inside the signed Linux maintenance schedule/.test(jobPage) && /still needs your approval/.test(jobPage));
  r = await under(lplan({ nb: Date.now() + 5 * 3_600_000, na: Date.now() + 6 * 3_600_000 }));
  check('linux-schedule: a plan that starts outside the window is refused (outside_signed_window)', r.status === 409 && r.body?.error === 'outside_signed_window', JSON.stringify(r.body));
  r = await under(lplan({ na: Date.now() + 3.9 * 3_600_000 }));
  check('linux-schedule: a plan valid past the window\'s end is refused (outside_signed_window)', r.status === 409 && r.body?.error === 'outside_signed_window', JSON.stringify(r.body));
  r = await under(lplan({ action: { id: 'linux.packages.scan', version: 1 }, params: { mode: 'scan' }, risk: 'low' }));
  check('linux-schedule: an action another phase asks for is refused (a scan in the reboot window: action_not_in_phase)', r.status === 409 && r.body?.error === 'action_not_in_phase', JSON.stringify(r.body));
  r = await under(lplan({ action: { id: 'linux.packages.scan', version: 1 }, params: { mode: 'scan' }, risk: 'low' }), { phase: 'scan' });
  check('linux-schedule: the scan in the scan window is admitted', r.status === 201, JSON.stringify(r.body));
  r = await under(lplan({ action: { id: 'linux.packages.scan', version: 1 }, params: { mode: 'scan' }, risk: 'low' }), { phase: 'download' });
  check('linux-schedule: a phase the signed schedule does not have is refused (phase_not_scheduled)', r.status === 409 && r.body?.error === 'phase_not_scheduled', JSON.stringify(r.body));
  r = await under(lplan(), { zone: 'America/New_York' });
  check('linux-schedule: a zone the document does not name is refused (zone_not_signed)', r.status === 409 && r.body?.error === 'zone_not_signed', JSON.stringify(r.body));
  r = await under(lplan(), { scheduleDigest: 'f'.repeat(64) });
  check('linux-schedule: another version of the schedule is refused (schedule_digest_mismatch)', r.status === 409 && r.body?.error === 'schedule_digest_mismatch', JSON.stringify(r.body));
  r = await under({ ...lplan(), targets: [{ ...lt, businessId: BIZ_B, businessName: 'Birch' }], policy: { risk: 'high', approvalsRequired: 2, customerSignoff: true } });
  check('linux-schedule: a computer of another business is refused (business_mismatch)', r.status === 409 && r.body?.error === 'business_mismatch', JSON.stringify(r.body));
  r = await under(pin);
  check('linux-schedule: the same plan again gets the same answer', r.status === 201 && r.body.jobId === pin.jobId, JSON.stringify(r.body));
  r = await lsPost('', { schedule: { ...doc, name: 'Other' } });
  check('linux-schedule: a different document under the same id is refused (schedule_id_reused)', r.status === 409 && r.body?.error === 'schedule_id_reused', JSON.stringify(r.body));
  r = await decide(pin.jobId, people.olivia);
  const r2 = await decide(pin.jobId, people.quinn);
  check('linux-schedule: the admitted plan is signed by its own two approvers, as any plan', r.status === 200 && r2.status === 200 && r2.body.status === 'SIGNED', JSON.stringify(r2.body));
  const pin2 = lplan();
  check('linux-schedule: a second plan is admitted', (await under(pin2)).status === 201);
  r = await lsPost(`/${doc.scheduleId}/revoke`, { reason: 'replaced by revision 2' });
  check('linux-schedule: revoking is one-way', r.status === 200 && r.body.status === 'REVOKED');
  r = await decide(pin2.jobId, people.olivia);
  check('linux-schedule: a plan admitted under a schedule revoked since cannot be approved (schedule_not_active)', r.status >= 400 && r.body?.error === 'schedule_not_active', JSON.stringify(r.body));
  r = await under(lplan());
  check('linux-schedule: and nothing new is admitted under it', r.status === 409 && r.body?.error === 'schedule_not_active', JSON.stringify(r.body));
  r = await lsPost('', { schedule: lsDoc({ zones: ['UTC', 'Europe/London'] }) });
  check('linux-schedule: a schedule with its own zone names that zone only (zones_mismatch)', r.status === 409 && r.body?.error === 'zones_mismatch', JSON.stringify(r.body));
  r = await lsPost('', { schedule: lsDoc({ schedule: sched({ scan: null, reboot: null }) }) });
  check('linux-schedule: a schedule with no window is refused (schedule_empty)', r.status === 409 && r.body?.error === 'schedule_empty', JSON.stringify(r.body));
  r = await lsPost('', { schedule: { ...lsDoc(), extra: 1 } });
  check('linux-schedule: an extra field is refused (invalid_schedule)', r.status === 409 && r.body?.error === 'invalid_schedule', JSON.stringify(r.body));
  // The pure decision: excluded weekdays are cut out of install and reboot, not out of a scan.
  const today = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'][new Date().getUTCDay()];
  const exd = lsDoc({ schedule: sched({ excludedWeekdays: [today] }) });
  const st = { doc: exd, digest: LS.linuxScheduleDigest(exd), status: 'ACTIVE', signatureValid: true, quorum: true };
  const rbt = lplan({ nb: Date.now() + 60_000, na: Date.now() + 1_800_000 });
  const dec = LS.evaluateLinuxSchedulePlan(st, { plan: rbt, scheduleDigest: st.digest, phase: 'reboot', zone: 'UTC' });
  const scn = LS.evaluateLinuxSchedulePlan(st, { plan: lplan({ action: { id: 'linux.packages.scan', version: 1 }, params: { mode: 'scan' }, risk: 'low', nb: Date.now() + 60_000, na: Date.now() + 1_800_000 }), scheduleDigest: st.digest, phase: 'scan', zone: 'UTC' });
  // Late in the UTC day the window's today-part may be zero length after the cut; either way a reboot today is refused.
  check('linux-schedule: a reboot on an excluded weekday is refused, a scan the same day is not', !dec.ok && dec.code === 'outside_signed_window' && scn.ok, JSON.stringify({ dec, scn }));
  check('linux-schedule: a lost quorum or a bad signature signs nothing', LS.evaluateLinuxSchedulePlan({ ...st, quorum: false }, { plan: rbt, scheduleDigest: st.digest, phase: 'scan', zone: 'UTC' }).code === 'schedule_quorum_lost'
    && LS.evaluateLinuxSchedulePlan({ ...st, signatureValid: false }, { plan: rbt, scheduleDigest: st.digest, phase: 'scan', zone: 'UTC' }).code === 'schedule_signature_invalid');
  check('linux-schedule: the quorum is the patch policy\'s (two approvers who did not propose it; customer sign-off where required; direct needs none)',
    !LS.linuxScheduleQuorum(exd, [{ userId: 'a', role: 'approver' }], false) && LS.linuxScheduleQuorum(exd, [{ userId: 'a', role: 'approver' }, { userId: 'b', role: 'approver' }], false)
    && !LS.linuxScheduleQuorum(exd, [{ userId: 'a', role: 'approver' }, { userId: people.requester.userId, role: 'approver' }], false)
    && !LS.linuxScheduleQuorum(exd, [{ userId: 'a', role: 'approver' }, { userId: 'b', role: 'approver' }], true) && LS.linuxScheduleQuorum(exd, [], false, true) && !LS.linuxScheduleQuorum(exd, [], true, true));
  check('linux-schedule: the coverage digest ignores id, author, reason and date, and sees schedule and zones',
    LS.linuxScheduleCoverage(lsDoc()) === LS.linuxScheduleCoverage(lsDoc({ reason: 'again', createdBy: { userId: 'user_olivia01', name: 'O' } }))
    && LS.linuxScheduleCoverage(lsDoc()) !== LS.linuxScheduleCoverage(lsDoc({ schedule: sched({ excludedWeekdays: ['sun'] }) })));
  const cli = spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), 'linux-schedule', 'list'], { env: { ...process.env, APPROVAL_SIGNER_DIR: dir }, encoding: 'utf8' });
  check('linux-schedule: the operator lists them (revoked, with its reason)', cli.status === 0 && cli.stdout.includes(doc.scheduleId) && /REVOKED/.test(cli.stdout) && /replaced by revision 2/.test(cli.stdout), cli.stderr || cli.stdout);
}

await s.close();
const s2 = startSigner({ dir, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
await Promise.all([s2.internal, s2.pub].map((x) => new Promise((res) => (x.listening ? res() : x.once('listening', res)))));
const PUB2 = `http://127.0.0.1:${s2.pub.address().port}`;
const INT2 = `http://127.0.0.1:${s2.internal.address().port}`;
const replay = await j(`${PUB2}/approve/${p8.jobId}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: c8.body.challengeId, assertion: a8 }) });
check('a replayed decision after a restart is refused', replay.status === 409 && replay.body.error === 'challenge_used', JSON.stringify(replay.body));
check('signed state survives a restart', (await j(`${INT2}/internal/v1/plans/${p1.jobId}`)).body.status === 'SIGNED');
await s2.close();

// ── the roster ceremony ────────────────────────────────────────────────────
const cli = (args, env = {}) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir, ...env } });
const newbie = syntheticPasskey({ userId: 'user_newbie01', name: 'New approver' });
let out = cli(['roster', 'add', '--export', newbie.export(), '--approve', BIZ_A, '--confirm-fingerprint', '0000-0000-0000-0000']);
check('roster add refuses a fingerprint that was not read back', out.status !== 0 && /Fingerprint check failed/.test(out.stderr));
out = cli(['roster', 'add', '--export', newbie.export(), '--customer', '*', '--confirm-fingerprint', core.fingerprint(newbie)]);
check('roster add refuses a customer sign-off for every business', out.status !== 0);
out = cli(['roster', 'add', '--export', newbie.export(), '--approve', BIZ_A, '--confirm-fingerprint', core.fingerprint(newbie)]);
check('roster add accepts the fingerprint the approver reads from their Passkeys page', out.status === 0, out.stderr);
out = cli(['roster', 'disable', '--user', newbie.userId]);
check('roster disable takes effect in the file the server reads', out.status === 0 && JSON.parse(readFileSync(join(dir, 'roster.json'), 'utf8')).members.find((m) => m.userId === newbie.userId)?.disabled === true);
out = cli(['keygen']);
check('keygen refuses to overwrite a signing key', out.status !== 0 && /refusing to overwrite/.test(out.stderr));

// ── 0.34: device result keys — pinned on approval, verified before a later ring ──
{
  const s3 = startSigner({ dir, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
  await Promise.all([s3.internal, s3.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
  const INTERNAL = `http://127.0.0.1:${s3.internal.address().port}`;
  const PUBLIC = `http://127.0.0.1:${s3.pub.address().port}`;
  const P = require(join(dist, 'actions', 'patch-policy.js'));
  const sha = (x) => createHash('sha256').update(x).digest('hex');
  const hhmm = (t) => `${String(t.getUTCHours()).padStart(2, '0')}:${String(t.getUTCMinutes()).padStart(2, '0')}`;
  const t0 = new Date();
  const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
  const CU = { updateId: '5a1b2c3d-0000-4000-8000-000000000001', revision: 201, kb: 'KB5044284', title: '2026-11 Cumulative Update', className: 'Security Updates', severity: 'Critical' };
  const dev = { canary: deviceKey(), r1: deviceKey(), forger: deviceKey() };
  const computer = (name, rid, k) => ({ endpointId: `ep_${name}_0001`, hostname: name.toUpperCase(), rustdeskId: rid, deviceSecretSha256: sha(name), resultKey: k.key });
  const CANARY = computer('canary', '210000001', dev.canary), R1 = computer('ringone', '210000002', dev.r1);
  const author = { userId: people.requester.userId, name: people.requester.name };
  const window = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hhmm(new Date(t0.getTime() - 3600_000)), end: hhmm(new Date(t0.getTime() + 3 * 3600_000)), timezone: 'UTC' };
  const mkDoc = (rings) => ({
    schema: 'rem0te-patch-policy/1', policyId: randomBytes(16).toString('hex'), name: 'Acme nightly', businessId: BIZ_A, businessName: 'Acme',
    rings, allow: { classifications: [SEC] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never',
    createdAt: t0.toISOString(), expiresAt: new Date(t0.getTime() + 7 * 86_400_000).toISOString(), createdBy: author, reason: 'signed results test',
  });
  const propose = (doc) => j(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: doc }) });
  const approvePolicy = async (id, who) => {
    const c = await j(`${PUBLIC}/approve/policy/${id}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision: 'approve', role: 'approver' }) });
    if (c.status !== 200) return c;
    return j(`${PUBLIC}/approve/policy/${id}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) }) });
  };
  const ringPlan = (doc, digest, ring, computers, dep) => ({
    schema: 'rem0te-action-plan/1', jobId: jobId(), action: { id: 'windows.update.install', version: 1 },
    artifact: { target: 'windows/rem0te-agent.exe', sha256: AGENT_SHA },
    params: { updates: [{ updateId: CU.updateId, revision: CU.revision }], reboot: 'never', allow: P.allowParams(doc.allow) },
    targets: computers.map((c) => ({ endpointId: c.endpointId, businessId: BIZ_A, businessName: 'Acme', hostname: c.hostname, deviceClass: 'WORKSTATION', rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256 })),
    requestedBy: { ...author, via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: `ring ${ring}`,
    policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false },
    // A later ring starts after the ring before it was signed.
    window: { notBefore: new Date(Date.now() + (ring ? 2000 : -1000)).toISOString(), notAfter: new Date(Date.now() + 3600_000).toISOString() },
    display: { updates: [CU], deployment: { id: dep, name: 'Acme nightly', ring, rings: doc.rings.length }, policy: { id: doc.policyId, name: doc.name, digest } },
    createdAt: new Date().toISOString(), approvers: [], signedAt: null,
  });
  const underPolicy = (id, body) => j(`${INTERNAL}/internal/v1/policies/${id}/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const doc1 = mkDoc([[CANARY], [R1]]);
  const unkeyed = mkDoc([[{ ...CANARY, resultKey: undefined }], [R1]]);
  delete unkeyed.rings[0][0].resultKey;
  let r = await propose(unkeyed);
  check('the signer refuses a policy whose canary has no result key (a pre-0.34 agent) → result_key_missing', r.status === 409 && r.body?.error === 'result_key_missing', JSON.stringify(r.body));
  r = await propose(doc1);
  check('a policy naming each computer\'s result key is accepted for approval', r.status === 201, JSON.stringify(r.body));
  const digest1 = r.body.digest;
  const page = await (await fetch(`${PUBLIC}/approve/policy/${doc1.policyId}`)).text();
  check('the approval page shows each computer\'s result-key fingerprint, as first seen here, with how to check it',
    page.includes(core.resultKeyFingerprint(CANARY.resultKey)) && page.includes(core.resultKeyFingerprint(R1.resultKey)) && /first time this signer sees it/.test(page) && /rem0te-agent\.exe status/.test(page));
  check('nothing is pinned before the policy is approved', !existsSync(join(dir, 'device-keys', `${core.deviceIdentity(CANARY)}.json`)));
  await approvePolicy(doc1.policyId, people.olivia);
  r = await approvePolicy(doc1.policyId, people.quinn);
  check('two approvers make the policy active', r.status === 200 && r.body.status === 'ACTIVE', JSON.stringify(r.body).slice(0, 200));
  const pinFile = join(dir, 'device-keys', `${core.deviceIdentity(CANARY)}.json`);
  check('approving it pins each computer\'s key to its enrolled identity, on the signer\'s disk', existsSync(pinFile) && JSON.parse(readFileSync(pinFile, 'utf8')).resultKey === CANARY.resultKey);
  const page2 = await (await fetch(`${PUBLIC}/approve/policy/${doc1.policyId}`)).text();
  check('the page then says the key is pinned', /— pinned /.test(page2));

  // A compromised portal proposes a second policy for the same canary, with a key of its own.
  const swapped = mkDoc([[{ ...CANARY, resultKey: dev.forger.key }], [R1]]);
  r = await propose(swapped);
  check('a later policy naming another key for a pinned computer is refused at proposal → device_key_changed', r.status === 409 && r.body?.error === 'device_key_changed' && /device-key forget/.test(r.body.message), JSON.stringify(r.body));

  // 0.63 (§76): over HTTP, a policy that never expires is admitted and shown as such; an unknown value is not.
  {
    const nk = { a: deviceKey(), b: deviceKey() };
    const NA = computer('neverone', '210000011', nk.a), NB = computer('nevertwo', '210000012', nk.b);
    const dn = mkDoc([[NA], [NB]]); delete dn.expiresAt; dn.expiry = 'never';
    r = await propose(dn);
    check('the signer admits a policy with expiry "never" over HTTP', r.status === 201 && r.body?.digest === P.policyDigest(dn), JSON.stringify(r.body));
    const pn = await (await fetch(`${PUBLIC}/approve/policy/${dn.policyId}`)).text();
    check('…and its approval page says it never expires', /<th>Expires<\/th><td><strong>Never<\/strong>/.test(pn) || /Expires[\s\S]{0,40}<strong>Never<\/strong>/.test(pn));
    const dbad = mkDoc([[NA], [NB]]); delete dbad.expiresAt; dbad.expiry = 'forever';
    r = await propose(dbad);
    check('the signer refuses expiry "forever" over HTTP (invalid_policy)', r.status === 409 && r.body?.error === 'invalid_policy', JSON.stringify(r.body));
    const dboth = { ...mkDoc([[NA], [NB]]), expiry: 'never' };
    r = await propose(dboth);
    check('the signer refuses a date and "never" together (expiry_conflict)', r.status === 409 && r.body?.error === 'expiry_conflict', JSON.stringify(r.body));
  }

  // The canary under the approved policy; the ledger records the plan's hash.
  const dep = `dep_${randomBytes(4).toString('hex')}`;
  const p0 = ringPlan(doc1, digest1, 0, [CANARY], dep);
  r = await underPolicy(doc1.policyId, { plan: p0, policyDigest: digest1, evidence: null });
  check('the canary is signed under the policy', r.status === 201, JSON.stringify(r.body));
  const env0 = (await j(`${INTERNAL}/internal/v1/plans/${p0.jobId}`)).body.envelope;
  const planSha = sha(Buffer.from(env0.plan, 'base64'));
  const rec = JSON.parse(readFileSync(join(dir, 'policies', `${doc1.policyId}.json`), 'utf8'));
  check('the signer\'s ledger records the sha256 of the exact plan bytes it signed', rec.ledger[0].planSha256 === planSha);

  const resultAt = new Date(Date.now() - 1000);
  const genuine = signStatement(dev.canary, 'result', resultStatement({ jobId: p0.jobId, planSha256: planSha, rustdeskId: CANARY.rustdeskId, deviceSecretSha256: CANARY.deviceSecretSha256, outcome: 'succeeded', completedAt: resultAt.toISOString(), updates: [{ updateId: CU.updateId, revision: CU.revision, state: 'installed' }] }));
  const scan = (k) => signStatement(k, 'scan', scanStatement({ rustdeskId: CANARY.rustdeskId, deviceSecretSha256: CANARY.deviceSecretSha256, scannedAt: new Date(resultAt.getTime() + 500).toISOString(), installed: [`${CU.updateId}@${CU.revision}`] }));
  const target = (res, sc) => ({ endpointId: CANARY.endpointId, status: 'SUCCEEDED', statusReason: null, reconciled: false, resultAt: resultAt.toISOString(),
    result: { outcome: 'succeeded', updates: [{ updateId: CU.updateId, revision: CU.revision, state: 'installed' }] },
    scan: { scannedAt: new Date(resultAt.getTime() + 500).toISOString(), error: false, rebootPending: false, offered: [], installed: [`${CU.updateId}@${CU.revision}`] },
    ...(res ? { signedResult: res } : {}), ...(sc ? { signedScan: sc } : {}) });
  const ev = (t) => ({ previousJobId: p0.jobId, jobStatus: 'SUCCEEDED', targets: [t] });
  r = await underPolicy(doc1.policyId, { plan: ringPlan(doc1, digest1, 1, [R1], dep), policyDigest: digest1, evidence: ev(target(null, null)) });
  check('ring 1 on the portal\'s word alone (no device signature) → 409 result_signature_missing', r.status === 409 && r.body?.error === 'result_signature_missing', JSON.stringify(r.body));
  const forgedRes = signStatement(dev.forger, 'result', JSON.parse(Buffer.from(genuine.statement, 'base64').toString('utf8')));
  r = await underPolicy(doc1.policyId, { plan: ringPlan(doc1, digest1, 1, [R1], dep), policyDigest: digest1, evidence: ev(target(forgedRes, scan(dev.forger))) });
  check('ring 1 on a canary success the portal signed itself → 409 result_wrong_device', r.status === 409 && r.body?.error === 'result_wrong_device', JSON.stringify(r.body));
  const replayed = signStatement(dev.canary, 'result', resultStatement({ ...JSON.parse(Buffer.from(genuine.statement, 'base64').toString('utf8')), jobId: jobId() }));
  r = await underPolicy(doc1.policyId, { plan: ringPlan(doc1, digest1, 1, [R1], dep), policyDigest: digest1, evidence: ev(target(replayed, scan(dev.canary))) });
  check('ring 1 on the canary\'s genuine result about another job → 409 result_wrong_plan', r.status === 409 && r.body?.error === 'result_wrong_plan', JSON.stringify(r.body));
  r = await underPolicy(doc1.policyId, { plan: ringPlan(doc1, digest1, 1, [R1], dep), policyDigest: digest1, evidence: ev(target(genuine, scan(dev.canary))) });
  check('ring 1 on the canary\'s genuine signed success and scan → signed', r.status === 201, JSON.stringify(r.body));
  // 0.215 (§210, sec.agent-secret-rotation-approvals): the digest a policy
  // names is the computer's enrolment identity. A rotation that carried it
  // changes nothing the signer sees: the canary still signs with the digest
  // the policy approved (the genuine statement above, accepted), and its pin
  // is still found under the same identity. What the signer refuses is what
  // it refused before: a statement or plan naming any other digest (an
  // uncarried rotation, a re-enrolment, another computer).
  {
    const prevEntry = JSON.parse(readFileSync(join(dir, 'policies', `${doc1.policyId}.json`), 'utf8')).ledger.find((e) => e.ring === 0);
    const gate = (res) => P.verifiedGateTargets(doc1.rings[0], prevEntry, ev(target(res, scan(dev.canary))), new Date());
    const carried = gate(genuine);
    check('§210: a carried rotation is invisible to the signer: the canary\'s result names the identity the policy approved, and is verified', carried.ok === true, JSON.stringify(carried));
    const newDigest = signStatement(dev.canary, 'result', resultStatement({ ...JSON.parse(Buffer.from(genuine.statement, 'base64').toString('utf8')), deviceSecretSha256: sha('canary-rotated-secret') }));
    let g = gate(newDigest);
    check('§210: a result naming the new secret\'s digest (a rotation that did not carry the identity) is refused → result_wrong_device', g.ok === false && g.code === 'result_wrong_device', JSON.stringify(g));
    const otherComputer = signStatement(dev.canary, 'result', resultStatement({ ...JSON.parse(Buffer.from(genuine.statement, 'base64').toString('utf8')), rustdeskId: R1.rustdeskId, deviceSecretSha256: R1.deviceSecretSha256 }));
    g = gate(otherComputer);
    check('§210: a result naming another computer\'s identity is refused → result_wrong_device', g.ok === false && g.code === 'result_wrong_device', JSON.stringify(g));
    const reenrolled = ringPlan(doc1, digest1, 1, [{ ...R1, deviceSecretSha256: sha('ringone-reenrolled') }], dep);
    r = await underPolicy(doc1.policyId, { plan: reenrolled, policyDigest: digest1, evidence: ev(target(genuine, scan(dev.canary))) });
    check('§210: a plan naming a re-enrolled computer (another digest) is refused → computer_not_in_policy', r.status === 409 && r.body?.error === 'computer_not_in_policy', JSON.stringify(r.body));
    const crossed = ringPlan(doc1, digest1, 1, [{ ...R1, rustdeskId: CANARY.rustdeskId, deviceSecretSha256: CANARY.deviceSecretSha256 }], dep);
    r = await underPolicy(doc1.policyId, { plan: crossed, policyDigest: digest1, evidence: ev(target(genuine, scan(dev.canary))) });
    check('§210: a plan naming ring 1\'s computer with the canary\'s identity is refused → computer_not_in_policy', r.status === 409 && r.body?.error === 'computer_not_in_policy', JSON.stringify(r.body));
    check('§210: the canary\'s pinned key is found under the same identity after a carried rotation, and not under the new secret\'s digest',
      existsSync(join(dir, 'device-keys', `${core.deviceIdentity(CANARY)}.json`)) && !existsSync(join(dir, 'device-keys', `${core.deviceIdentity({ ...CANARY, deviceSecretSha256: sha('canary-rotated-secret') })}.json`)));
  }

  const st = await j(`${INTERNAL}/internal/v1/policies/${doc1.policyId}`);
  check('each refusal is kept with the policy, by code', ['result_signature_missing', 'result_wrong_device', 'result_wrong_plan'].every((c) => st.body.refusals.some((x) => x.code === c)), JSON.stringify(st.body.refusals.map((x) => x.code)));

  // The pin is write-once for the serving process, and only the operator CLI removes it.
  const { SignerStore } = require(join(dist, 'approval-signer', 'store.js'));
  const store = new SignerStore(dir);
  check('the store will not overwrite a pin', store.pinDeviceKey({ ...JSON.parse(readFileSync(pinFile, 'utf8')), resultKey: dev.forger.key }) === false && JSON.parse(readFileSync(pinFile, 'utf8')).resultKey === CANARY.resultKey);
  const cli = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir } });
  let out = cli(['device-key', 'list']);
  check('device-key list shows each pinned computer with its fingerprint', out.status === 0 && out.stdout.includes(CANARY.endpointId) && out.stdout.includes(core.resultKeyFingerprint(CANARY.resultKey)), out.stdout + out.stderr);
  out = cli(['device-key', 'forget', '--endpoint', CANARY.endpointId]);
  check('device-key forget needs a reason', out.status !== 0);
  out = cli(['device-key', 'forget', '--endpoint', CANARY.endpointId, '--reason', 'agent state lost; new fingerprint read from the computer']);
  check('device-key forget removes the pin', out.status === 0 && !existsSync(pinFile), out.stderr);
  r = await propose(swapped);
  check('after the operator forgets the pin, a policy naming the new key may be proposed (and needs two approvals again)', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  await s3.close();

  // ── 0.40: direct mode ───────────────────────────────────────────────────
  // Its own signer and directory, so the policy can be changed under it.
  {
    const sr = require(join(dist, 'actions', 'script-run.js'));
    const d4 = mkdtempSync(join(tmpdir(), 'rem0te-signer-direct-'));
    writeFileSync(join(d4, 'signer.key'), generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    writeFileSync(join(d4, 'roster.json'), JSON.stringify({ members: [member(people.requester, ['*']), member(people.olivia, ['*']), member(people.quinn, ['*'])] }));
    const cli4 = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: d4 } });
    const pol4 = () => JSON.parse(readFileSync(join(d4, 'policy.json'), 'utf8'));
    const log4 = () => (existsSync(join(d4, 'policy-changes.log')) ? readFileSync(join(d4, 'policy-changes.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : []);

    // The CLI is the only writer; absent means signed.
    let o = cli4(['policy', 'show']);
    check('direct: a fresh signer has no approval mode set (absent is signed)', o.status === 0 && JSON.parse(o.stdout).default.approval === undefined && core.policyFor(JSON.parse(o.stdout), BIZ_A).approval === 'signed', o.stderr);
    o = cli4(['policy', 'set', '--business', BIZ_A, '--approval', 'yes']);
    check('direct: policy set refuses an approval value other than direct / signed', o.status === 2 && !existsSync(join(d4, 'policy.json')), o.stderr);
    o = cli4(['policy', 'set', '--business', 'short', '--approval', 'direct']);
    check('direct: policy set refuses something that is not a business id or default', o.status === 2, o.stderr);
    cli4(['policy', 'set', '--business', BIZ_B, '--customer-signoff', 'required']);
    o = cli4(['policy', 'set', '--business', BIZ_B, '--approval', 'direct']);
    check('direct: refused for a business that requires customer sign-off, saying why', o.status === 2 && /requires customer sign-off/.test(o.stderr) && /nobody could sign off first/.test(o.stderr) && pol4().businesses[BIZ_B].approval === undefined, o.stderr);
    o = cli4(['policy', 'set', '--business', BIZ_A, '--approval', 'direct']);
    check('direct: policy set --approval direct is written for that business only, with a warning of what it gives up', o.status === 0 && pol4().businesses[BIZ_A].approval === 'direct' && pol4().default.approval === undefined && /Anyone who fully controls the portal/.test(o.stderr), o.stderr);
    o = cli4(['policy', 'set', '--business', BIZ_A, '--customer-signoff', 'required']);
    check('direct: turning customer sign-off on while direct is refused, saying why', o.status === 2 && /is in direct mode/.test(o.stderr) && pol4().businesses[BIZ_A].customerSignoff === false, o.stderr);
    const lg = log4();
    check('direct: every accepted policy change is appended to policy-changes.log, refusals are not', lg.length === 2 && lg[1].business === BIZ_A && lg[1].before === null && lg[1].after.approval === 'direct' && lg[0].after.customerSignoff === true, JSON.stringify(lg));
    check('direct: policyFor treats a hand-edited direct + customer sign-off as signed (the stricter)', core.policyFor({ default: { customerSignoff: true, approval: 'direct' }, businesses: {} }, BIZ_A).approval === 'signed'
      && core.policyFor({ default: { customerSignoff: false, approval: 'Direct' }, businesses: {} }, BIZ_A).approval === 'signed');

    const s4 = startSigner({ dir: d4, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
    await Promise.all([s4.internal, s4.pub].map((x) => new Promise((rr) => (x.listening ? rr() : x.once('listening', rr)))));
    const IN4 = `http://127.0.0.1:${s4.internal.address().port}`, PUB4 = `http://127.0.0.1:${s4.pub.address().port}`;
    const post4 = (p, body) => j(`${IN4}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const keys4 = (await j(`${IN4}/internal/v1/keys`)).body;
    const open4 = (env) => {
      const k = keys4.keys.find((x) => x.kid === env?.kid);
      if (!k) return null;
      const pub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(k.ed25519, 'base64')]), format: 'der', type: 'spki' });
      const bytes = Buffer.from(env.plan, 'base64');
      return verify(null, Buffer.concat([Buffer.from('rem0te-action-plan-v1\n'), bytes]), pub, Buffer.from(env.sig, 'base64')) ? JSON.parse(bytes.toString('utf8')) : null;
    };
    const directPlan = (o2 = {}) => { const p = plan({ ...o2 }); p.policy = { risk: p.policy.risk, approvalsRequired: 0, customerSignoff: false, approval: 'direct' }; return p; };

    // Read only over HTTP.
    let r = await j(`${IN4}/internal/v1/policy/${BIZ_A}`);
    check('direct: the portal reads a business\'s approval mode from the signer', r.status === 200 && r.body.approval === 'direct' && r.body.customerSignoff === false, JSON.stringify(r.body));
    r = await j(`${IN4}/internal/v1/policy/default`);
    check('direct: the default policy (which governs the allowlist) reads as signed', r.status === 200 && r.body.approval === 'signed', JSON.stringify(r.body));
    const before = readFileSync(join(d4, 'policy.json'), 'utf8');
    const writes = await Promise.all(['POST', 'PUT', 'PATCH', 'DELETE'].map((method) => j(`${IN4}/internal/v1/policy/${BIZ_B}`, { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ approval: 'direct' }) })));
    const pubW = await j(`${PUB4}/internal/v1/policy/${BIZ_B}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ approval: 'direct' }) });
    check('direct: no method on either listener changes the policy', writes.every((w) => w.status === 404 || w.status === 405) && pubW.status === 404 && readFileSync(join(d4, 'policy.json'), 'utf8') === before, writes.map((w) => w.status).join(','));
    r = await j(`${IN4}/internal/v1/capabilities`);
    check('direct: capabilities report the default mode and a count of direct businesses', r.body?.direct === 1 && r.body?.approval?.default === 'signed' && r.body.approval.directBusinesses === 1, JSON.stringify(r.body?.approval));

    // Admission: the plan says direct exactly when the policy does.
    for (const [name, p, code] of [
      ['a plan for a direct business that does not say so', plan({ biz: BIZ_A }), 'policy_mismatch'],
      ['a direct plan for a business in signed mode', directPlan({ biz: 'biz_other_0001' }), 'policy_mismatch'],
      ['a direct plan asking for approvals', (() => { const p = directPlan(); p.policy.approvalsRequired = 1; return p; })(), 'policy_mismatch'],
      ['a direct plan asking for customer sign-off', (() => { const p = directPlan(); p.policy.customerSignoff = true; return p; })(), 'direct_with_customer_signoff'],
      ['approval: "signed" (only "direct" is a value)', (() => { const p = plan({ biz: 'biz_other_0001' }); p.policy.approval = 'signed'; return p; })(), 'invalid_plan'],
      ['a plan carrying approvers', (() => { const p = directPlan(); p.approvers = [{ userId: people.olivia.userId, name: 'O', role: 'approver', credentialSha256: 'c'.repeat(64), at: new Date().toISOString() }]; return p; })(), 'invalid_plan'],
      ['zero approvals without direct', (() => { const p = plan({ biz: 'biz_other_0001' }); p.policy.approvalsRequired = 0; return p; })(), 'too_few_approvals_required'],
    ]) {
      const x = await post4('/internal/v1/plans', { plan: p });
      check(`direct: admission refuses ${name}`, x.status === 409 && x.body?.error === code, JSON.stringify(x.body));
    }

    // Signed at admission, workstation and server, with no approvers.
    for (const [what, p] of [['a workstation (low)', directPlan()], ['a server (high)', directPlan({ deviceClass: 'SERVER' })]]) {
      const a = await post4('/internal/v1/plans', { plan: p });
      const env = (await j(`${IN4}/internal/v1/plans/${p.jobId}`)).body?.envelope;
      const signed = open4(env);
      check(`direct: ${what} plan is signed at admission, carrying the signed direct field and no approvers`,
        a.status === 201 && a.body.status === 'SIGNED' && a.body.direct === true && signed?.policy?.approval === 'direct' && signed.approvers.length === 0 && signed.requestedBy.userId === people.requester.userId && !!signed.signedAt, JSON.stringify(a.body));
      const again = await post4('/internal/v1/plans', { plan: p });
      check(`direct: the same ${what} plan again is the same signed job`, again.status === 201 && again.body.status === 'SIGNED' && JSON.stringify((await j(`${IN4}/internal/v1/plans/${p.jobId}`)).body.envelope) === JSON.stringify(env));
    }
    // A direct job has no decision to take.
    {
      const p = directPlan();
      await post4('/internal/v1/plans', { plan: p });
      const c = await j(`${PUB4}/approve/${p.jobId}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision: 'reject', role: 'approver' }) });
      check('direct: a signed direct job cannot be decided on the approval page', c.status === 409 && c.body?.error === 'not_awaiting', JSON.stringify(c.body));
    }
    // Every other check still applies first.
    {
      const ps = cli4(['pause', 'set', '--business', BIZ_A, '--reason', 'incident 12']);
      const p = directPlan();
      const x = await post4('/internal/v1/plans', { plan: p });
      check('direct: a pause still refuses the plan — nothing is signed', x.status === 409 && x.body?.error === 'paused' && !(await j(`${IN4}/internal/v1/plans/${p.jobId}`)).body?.envelope, JSON.stringify(x.body));
      const pid = (ps.stdout.match(/[A-Za-z0-9_-]{8,}/) ?? [''])[0];
      const cl = cli4(['pause', 'clear', '--id', pid, '--reason', 'incident 12 over']);
      if (cl.status !== 0) throw new Error(`pause clear: ${ps.stdout} ${cl.stderr}`);
      const off = directPlan({ params: { service: 'WinDefend' } });
      const y = await post4('/internal/v1/plans', { plan: off });
      check('direct: parameters outside the catalog are still refused', y.status === 409 && y.body?.error === 'params_not_allowed', JSON.stringify(y.body));
    }
    // 0.250 (§251): removing the agent is never signed in direct mode, and its
    // approval page leads with the destructive warning.
    {
      const RM = { action: { id: 'windows.agent.remove', version: 1 }, params: { rustdesk: 'keep' }, risk: 'high', hours: 2 };
      const d = directPlan(RM);
      d.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
      const x = await post4('/internal/v1/plans', { plan: d });
      check('§251: a direct plan to remove the agent is refused at admission (direct_not_allowed), for a business in direct mode', x.status === 409 && x.body?.error === 'direct_not_allowed' && !(await j(`${IN4}/internal/v1/plans/${d.jobId}`)).body?.envelope, JSON.stringify(x.body));
      const two = plan({ biz: BIZ_A, ...RM });
      const y = await post4('/internal/v1/plans', { plan: two });
      check('§251: nor is a two-approver plan for it signed at once in direct mode (the plan must match the business\'s mode)', y.status === 409 && y.body?.error === 'policy_mismatch', JSON.stringify(y.body));
      const one = plan({ biz: 'biz_other_0001', ...RM, approvalsRequired: 1 });
      const z = await post4('/internal/v1/plans', { plan: one });
      check('§251: one approver is not enough for it in signed mode', z.status === 409 && z.body?.error === 'too_few_approvals_required', JSON.stringify(z.body));
      const low = plan({ biz: 'biz_other_0001', ...RM, risk: 'low', approvalsRequired: 1 });
      const w = await post4('/internal/v1/plans', { plan: low });
      check('§251: nor is it ever low risk', w.status === 409 && w.body?.error === 'risk_mismatch', JSON.stringify(w.body));
      for (const params of [{ rustdesk: 'ask' }, { rustdesk: 'keep', path: 'C:\\Windows' }, {}]) {
        const q = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...RM, params }) });
        check(`§251: parameters ${JSON.stringify(params)} are refused`, q.status === 409 && q.body?.error === 'params_not_allowed', JSON.stringify(q.body));
      }
      const ok = plan({ biz: 'biz_other_0001', ...RM, params: { rustdesk: 'remove' } });
      const v = await post4('/internal/v1/plans', { plan: ok });
      check('§251: in signed mode it waits for two approvers', v.status === 201 && v.body.status === 'AWAITING_APPROVAL' && v.body.direct === false, JSON.stringify(v.body));
      const html = await (await fetch(`${PUB4}/approve/${ok.jobId}`)).text();
      check('§251: the approval page leads with the destructive warning, before everything else, and says RustDesk goes too',
        html.includes('data-destructive="1"') && html.includes('Destructive: This removes the Rem0te agent from the computer.') && html.indexOf('data-destructive') < html.indexOf('Before you approve') && html.includes('Removed too') && html.includes('2 approvers (high impact)'));
      const other = await (await fetch(`${PUB4}/approve/${(await (async () => { const p2 = plan({ biz: 'biz_other_0001' }); await post4('/internal/v1/plans', { plan: p2 }); return p2.jobId; })())}`)).text();
      check('§251: no other action carries the destructive banner', !other.includes('data-destructive'));
    }
    // 0.267 (§270, owner decision 2026-12-22): changing removable storage is never
    // signed in direct mode either, refused by the signer itself at admission.
    {
      const RS = { action: { id: 'windows.storage.removable', version: 1 }, params: { mode: 'block', classes: ['removable_disks'] }, risk: 'high', hours: 2 };
      const d = directPlan(RS);
      d.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
      const x = await post4('/internal/v1/plans', { plan: d });
      check('§270: a direct plan to change removable storage is refused at admission (direct_not_allowed), for a business in direct mode', x.status === 409 && x.body?.error === 'direct_not_allowed' && !(await j(`${IN4}/internal/v1/plans/${d.jobId}`)).body?.envelope, JSON.stringify(x.body));
      const restore = directPlan({ ...RS, params: { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: 'absent', write: 'absent' } } } });
      restore.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
      const r = await post4('/internal/v1/plans', { plan: restore });
      check('§270: nor a direct restore', r.status === 409 && r.body?.error === 'direct_not_allowed', JSON.stringify(r.body));
      const one = plan({ biz: 'biz_other_0001', ...RS, approvalsRequired: 1 });
      const z = await post4('/internal/v1/plans', { plan: one });
      check('§270: one approver is not enough for it in signed mode', z.status === 409 && z.body?.error === 'too_few_approvals_required', JSON.stringify(z.body));
      for (const params of [{ mode: 'block', classes: ['floppy'] }, { mode: 'block', classes: ['removable_disks'], key: 'HKLM\\SOFTWARE\\Run' }, { mode: 'restore', classes: ['removable_disks'] }]) {
        const q = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...RS, params }) });
        check(`§270: parameters ${JSON.stringify(params)} are refused`, q.status === 409 && q.body?.error === 'params_not_allowed', JSON.stringify(q.body));
      }
      const ok = plan({ biz: 'biz_other_0001', ...RS });
      const v = await post4('/internal/v1/plans', { plan: ok });
      check('§270: in signed mode it waits for two approvers', v.status === 201 && v.body.status === 'AWAITING_APPROVAL' && v.body.direct === false, JSON.stringify(v.body));
      const html = await (await fetch(`${PUB4}/approve/${ok.jobId}`)).text();
      check('§270: and carries no destructive banner (that stays windows.agent.remove\'s)', !html.includes('data-destructive') && html.includes('windows.storage.removable'));
    }
    // 0.268 (§271): rotating a local administrator password is never signed in
    // direct mode either, refused by the signer itself at admission, and its
    // parameters are closed (no password, a real escrow key id).
    {
      const xk = generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x;
      const kid = createHash('sha256').update(Buffer.from(xk, 'base64url')).digest('hex').slice(0, 16);
      const LA = { action: { id: 'windows.localadmin.rotate', version: 1 }, params: { account: 'rem0te-admin', create: false, length: 20, charset: 'alnum_symbols', escrowKey: xk, escrowKid: kid }, risk: 'high', hours: 8 };
      const d = directPlan(LA);
      d.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
      const x = await post4('/internal/v1/plans', { plan: d });
      check('§271: a direct plan to rotate a local administrator password is refused at admission (direct_not_allowed), for a business in direct mode', x.status === 409 && x.body?.error === 'direct_not_allowed' && !(await j(`${IN4}/internal/v1/plans/${d.jobId}`)).body?.envelope, JSON.stringify(x.body));
      const one = plan({ biz: 'biz_other_0001', ...LA, approvalsRequired: 1 });
      const z = await post4('/internal/v1/plans', { plan: one });
      check('§271: one approver is not enough for it in signed mode', z.status === 409 && z.body?.error === 'too_few_approvals_required', JSON.stringify(z.body));
      for (const params of [{ ...LA.params, password: 'Chosen#Password1' }, { ...LA.params, account: 'CORP\\admin' }, { ...LA.params, escrowKid: '0'.repeat(16) }, { ...LA.params, length: 12 }]) {
        const q = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...LA, params }) });
        check(`§271: parameters ${JSON.stringify(Object.keys(params).filter((k) => params[k] !== LA.params[k] || !(k in LA.params)))} are refused`, q.status === 409 && q.body?.error === 'params_not_allowed', JSON.stringify(q.body));
      }
      const ok = plan({ biz: 'biz_other_0001', ...LA });
      const v = await post4('/internal/v1/plans', { plan: ok });
      check('§271: in signed mode it waits for two approvers', v.status === 201 && v.body.status === 'AWAITING_APPROVAL' && v.body.direct === false, JSON.stringify(v.body));
      const html = await (await fetch(`${PUB4}/approve/${ok.jobId}`)).text();
      check('§271: its approval page names the action and the escrow key id, and carries no destructive banner', !html.includes('data-destructive') && html.includes('windows.localadmin.rotate') && html.includes(kid));
    }
    // 0.269 (§272): application control is never signed in direct mode either,
    // and the signer recomposes the policy from the signed rows: a hash that is
    // not that composition's, an XML parameter or a user-writable path is refused.
    {
      const AL = require(join(dist, 'actions', 'applocker-policy.js'));
      const ROW = { kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'LOB', publisher: 'O=ACME, C=US', product: 'ACME LOB', binary: '*', versionLow: '1.0.0.0', versionHigh: '*' };
      const c = AL.composePolicy(['Exe'], [ROW]), e = AL.composePolicy(['Exe'], [ROW], ['Exe']);
      const AP = { action: { id: 'windows.applocker.apply', version: 1 }, params: { collections: ['Exe'], rules: [ROW], policySha256: c.sha256, policyBytes: c.bytes }, risk: 'high', hours: 2 };
      const EN = { action: { id: 'windows.applocker.enforce', version: 1 }, params: { collections: ['Exe'], rules: [ROW], enforce: ['Exe'], auditedSha256: c.sha256, policySha256: e.sha256, policyBytes: e.bytes }, risk: 'high', hours: 2 };
      for (const [name, X] of [['apply', AP], ['enforce', EN]]) {
        const d = directPlan(X);
        d.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
        const x = await post4('/internal/v1/plans', { plan: d });
        check(`§272: a direct plan to ${name} application control is refused at admission (direct_not_allowed)`, x.status === 409 && x.body?.error === 'direct_not_allowed' && !(await j(`${IN4}/internal/v1/plans/${d.jobId}`)).body?.envelope, JSON.stringify(x.body));
        const one = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...X, approvalsRequired: 1 }) });
        check(`§272: one approver is not enough to ${name} it in signed mode`, one.status === 409 && one.body?.error === 'too_few_approvals_required', JSON.stringify(one.body));
      }
      for (const params of [{ ...AP.params, policySha256: 'f'.repeat(64) }, { ...AP.params, xml: '<AppLockerPolicy Version="1" />' }, { ...AP.params, rules: [{ ...ROW, kind: 'path', path: '%OSDRIVE%\\Users\\*' }] }, { collections: ['Exe'], rules: [], policySha256: AL.composePolicy(['Exe'], [], ['Exe']).sha256, policyBytes: AL.composePolicy(['Exe'], [], ['Exe']).bytes }]) {
        const q = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...AP, params }) });
        check(`§272: apply parameters refused (${Object.keys(params).join(',')})`, q.status === 409 && q.body?.error === 'params_not_allowed', JSON.stringify(q.body));
      }
      const q = await post4('/internal/v1/plans', { plan: plan({ biz: 'biz_other_0001', ...EN, params: { ...EN.params, auditedSha256: 'a'.repeat(64) } }) });
      check('§272: an enforce plan whose audited hash is not the rules\' audit-only policy is refused', q.status === 409 && q.body?.error === 'params_not_allowed', JSON.stringify(q.body));
      const ok = plan({ biz: 'biz_other_0001', ...AP });
      const v = await post4('/internal/v1/plans', { plan: ok });
      check('§272: in signed mode an apply waits for two approvers, without the destructive banner', v.status === 201 && v.body.status === 'AWAITING_APPROVAL' && !(await (await fetch(`${PUB4}/approve/${ok.jobId}`)).text()).includes('data-destructive'), JSON.stringify(v.body));
      const ok2 = plan({ biz: 'biz_other_0001', ...EN });
      const w = await post4('/internal/v1/plans', { plan: ok2 });
      const html = await (await fetch(`${PUB4}/approve/${ok2.jobId}`)).text();
      check('§272: an enforce waits for two approvers and its approval page leads with the destructive warning', w.status === 201 && html.includes('data-destructive="1"') && html.includes('Destructive: Enforcing application control blocks every program') && html.indexOf('data-destructive') < html.indexOf('Before you approve'), JSON.stringify(w.body));
    }
    // Signed mode is untouched beside it.
    {
      const p = plan({ biz: 'biz_other_0001' });
      const x = await post4('/internal/v1/plans', { plan: p });
      check('direct: a business in signed mode still waits for approval', x.status === 201 && x.body.status === 'AWAITING_APPROVAL' && x.body.direct === false, JSON.stringify(x.body));
    }

    // Patch policies: active at admission in direct mode; ring plans carry the flag.
    {
      const dk = deviceKey();
      const C = { endpointId: 'ep_directcanary', hostname: 'DCANARY', rustdeskId: '210000009', deviceSecretSha256: sha('dcanary'), resultKey: dk.key };
      const doc = mkDoc([[C]]);
      r = await post4('/internal/v1/policies', { policy: doc });
      check('direct: a patch policy is ACTIVE at admission, recorded as direct, with no approvals', r.status === 201 && r.body.status === 'ACTIVE' && r.body.direct === true, JSON.stringify(r.body));
      const st = await j(`${IN4}/internal/v1/policies/${doc.policyId}`);
      check('direct: its status says direct and lists no approvals; the computer\'s key is pinned', st.body.direct === true && st.body.approvals.length === 0 && existsSync(join(d4, 'device-keys', `${core.deviceIdentity(C)}.json`)), JSON.stringify(st.body).slice(0, 200));
      const dep = `dep_${randomBytes(4).toString('hex')}`;
      const rp = ringPlan(doc, r.body.digest, 0, [C], dep);
      const signedRp = await post4(`/internal/v1/policies/${doc.policyId}/plans`, { plan: rp, policyDigest: r.body.digest, evidence: null });
      check('direct: a ring plan that does not say direct is refused under a direct business', signedRp.status === 409 && signedRp.body?.error === 'policy_mismatch', JSON.stringify(signedRp.body));
      const rp2 = ringPlan(doc, r.body.digest, 0, [C], dep);
      rp2.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
      const ok = await post4(`/internal/v1/policies/${doc.policyId}/plans`, { plan: rp2, policyDigest: r.body.digest, evidence: null });
      const env = open4((await j(`${IN4}/internal/v1/plans/${rp2.jobId}`)).body?.envelope);
      check('direct: the canary ring is signed under the direct policy and carries the direct field', ok.status === 201 && env?.policy?.approval === 'direct' && env.approvers.length === 0, JSON.stringify(ok.body));
      // The business leaves direct mode: a policy activated with no approvals stops counting.
      cli4(['policy', 'set', '--business', BIZ_A, '--approval', 'signed']);
      const rp3 = ringPlan(doc, r.body.digest, 0, [C], `dep_${randomBytes(4).toString('hex')}`);
      const no = await post4(`/internal/v1/policies/${doc.policyId}/plans`, { plan: rp3, policyDigest: r.body.digest, evidence: null });
      check('direct: once the business is back to signed, a direct-activated policy signs nothing (policy_not_approved)', no.status === 409 && no.body?.error === 'policy_not_approved', JSON.stringify(no.body));
      const doc2 = mkDoc([[{ ...C }]]);
      r = await post4('/internal/v1/policies', { policy: doc2 });
      check('direct: in signed mode a new policy waits for approvals, as before', r.status === 201 && r.body.status === 'AWAITING_APPROVAL' && r.body.direct === false, JSON.stringify(r.body));
      cli4(['policy', 'set', '--business', BIZ_A, '--approval', 'direct']);
    }

    // The allowlist follows the default mode.
    {
      const AUTH = { userId: people.requester.userId, name: people.requester.name };
      const content = 'param([string]$Name)\nWrite-Output "hi $Name"\n';
      const prop = () => ({
        allowlistId: randomBytes(16).toString('hex'), scriptId: 'scr_direct00001', versionId: 'ver_' + randomBytes(6).toString('hex'), name: 'Hi', version: 1, description: 'Greets',
        businessId: BIZ_A, businessName: 'Acme', language: 'powershell', targetOs: 'windows', risk: 'medium',
        parameters: [{ name: 'Name', type: 'string', required: true, charset: 'identifier', maxLength: 32 }], contentSha256: sr.sha256Hex(content), content,
        contributors: [AUTH], reviewedBy: { ...AUTH, at: new Date().toISOString() }, proposedBy: AUTH,
      });
      r = await post4('/internal/v1/scripts', { proposal: prop() });
      check('direct: with the default policy signed, an entry reviewed by its own author is refused, even for a direct business', r.status === 409 && r.body?.error === 'invalid_script', JSON.stringify(r.body));
      const reviewed = { ...prop(), reviewedBy: { userId: 'user_review01', name: 'Rob', at: new Date().toISOString() } };
      r = await post4('/internal/v1/scripts', { proposal: reviewed });
      check('direct: with the default policy signed, an entry waits for two approvals, even for a direct business', r.status === 201 && r.body.status === 'AWAITING_APPROVAL' && r.body.direct === false, JSON.stringify(r.body));
      cli4(['policy', 'set', '--business', 'default', '--approval', 'direct']);
      const p1 = prop();
      r = await post4('/internal/v1/scripts', { proposal: p1 });
      check('direct: with the default policy direct, the author\'s self-reviewed entry is ACTIVE at admission, recorded as direct', r.status === 201 && r.body.status === 'ACTIVE' && r.body.direct === true, JSON.stringify(r.body));
      const g = await j(`${IN4}/internal/v1/scripts/${p1.allowlistId}`);
      check('direct: its status says direct and lists no decisions', g.body.direct === true && g.body.decisions.length === 0 && g.body.status === 'ACTIVE');
      const rp = directPlan({ deviceClass: 'WORKSTATION', action: { id: 'windows.script.run', version: 1 }, params: { scriptVersionId: p1.versionId, sha256: p1.contentSha256, parameters: { Name: 'x' }, timeoutMinutes: 5 }, script: sr.scriptBlockOf(p1) });
      rp.policy.risk = 'high';
      r = await post4('/internal/v1/plans', { plan: rp });
      check('direct: a run of the direct entry, requested by its author, is signed at admission', r.status === 201 && r.body.status === 'SIGNED', JSON.stringify(r.body));
      // Revoked: never signed again, direct or not.
      await post4(`/internal/v1/scripts/${p1.allowlistId}/revoke`, { reason: 'withdrawn in test' });
      const rp2 = { ...rp, jobId: randomBytes(16).toString('hex') };
      r = await post4('/internal/v1/plans', { plan: rp2 });
      check('direct: a revoked script is refused at admission (script_revoked), direct or not', r.status === 409 && r.body?.error === 'script_revoked', JSON.stringify(r.body));
      r = await post4('/internal/v1/scripts', { proposal: { ...prop(), allowlistId: randomBytes(16).toString('hex') } });
      check('direct: and its content can never be proposed again', r.status === 409 && r.body?.error === 'script_revoked', JSON.stringify(r.body));
      cli4(['policy', 'set', '--business', 'default', '--approval', 'signed']);
    }

    // Pure: the same rules without HTTP.
    {
      const now = new Date();
      const direct = { default: { customerSignoff: false }, businesses: { [BIZ_A]: { customerSignoff: false, approval: 'direct' } } };
      const signed = { default: { customerSignoff: false }, businesses: {} };
      const code = (f) => { try { f(); return null; } catch (e) { return e.code; } };
      check('pure: admitPlan accepts a direct plan only under a direct policy', code(() => core.admitPlan(directPlan(), direct, now)) === null && code(() => core.admitPlan(directPlan(), signed, now)) === 'policy_mismatch');
      check('pure: admitPlan refuses an undirected plan under a direct policy', code(() => core.admitPlan(plan(), direct, now)) === 'policy_mismatch');
      const doc = { createdBy: { userId: people.requester.userId } };
      check('pure: policyQuorum — no approvals count only under direct, never with customer sign-off', P.policyQuorum(doc, [], false, true) === true && P.policyQuorum(doc, [], false, false) === false && P.policyQuorum(doc, [], true, true) === false);
      check('pure: allowlistDirect reads only the default policy', core.allowlistDirect(direct) === false && core.allowlistDirect({ default: { customerSignoff: false, approval: 'direct' }, businesses: {} }) === true);
      const raw = { allowlistId: randomBytes(16).toString('hex'), scriptId: 'scr_x00000001', versionId: 'ver_x00000001', name: 'x', version: 1, description: 'x', businessId: BIZ_A, businessName: 'Acme', language: 'powershell', targetOs: 'windows', risk: 'medium', parameters: [], content: 'Write-Output 1\n', contentSha256: sr.sha256Hex('Write-Output 1\n'), contributors: [{ userId: 'user_a0000001', name: 'A' }], reviewedBy: { userId: 'user_a0000001', name: 'A', at: now.toISOString() }, proposedBy: { userId: 'user_a0000001', name: 'A' } };
      check('pure: admitScriptProposal — a self-reviewed entry only in direct, and then ACTIVE', code(() => core.admitScriptProposal(raw, now)) === 'invalid_script' && core.admitScriptProposal(raw, now, true).status === 'ACTIVE');
      // 0.206 (§200): a high-risk script needs an independent library review, in every mode.
      const hi = { ...raw, risk: 'high', allowlistId: randomBytes(16).toString('hex') };
      check('§200 pure: a high-risk self-reviewed proposal is refused, direct mode included', code(() => core.admitScriptProposal(hi, now, true)) === 'independent_review_required' && code(() => core.admitScriptProposal(hi, now, false)) === 'invalid_script');
      const auto = { ...hi, reviewedBy: { userId: 'rem0te-auto-approval', name: 'Rem0te: approved automatically, not reviewed', at: now.toISOString() } };
      check('§200 pure: a high-risk proposal reviewed only by the automatic approver is refused, direct or not', code(() => core.admitScriptProposal(auto, now, true)) === 'independent_review_required' && code(() => core.admitScriptProposal(auto, now, false)) === 'independent_review_required');
      const indep = { ...hi, reviewedBy: { userId: 'user_b0000002', name: 'B', at: now.toISOString() } };
      // 0.213 (§208): in direct mode that review must also be attested with the reviewer's passkey (verified by the caller, verifyReviewAttestation).
      const att = { userId: 'user_b0000002', credentialSha256: 'c'.repeat(64), challengeId: 'x'.repeat(43), requestId: 'd'.repeat(32) };
      check('§200/§208 pure: a high-risk proposal reviewed by someone who wrote none of it is admitted: in direct mode only with their verified attestation, otherwise awaiting approvals',
        code(() => core.admitScriptProposal(indep, now, true)) === 'review_attestation_required' && code(() => core.admitScriptProposal(indep, now, true, { ...att, userId: 'user_c0000003' })) === 'review_attestation_required'
          && core.admitScriptProposal(indep, now, true, att).status === 'ACTIVE' && core.admitScriptProposal(indep, now, false).status === 'AWAITING_APPROVAL');
      check('§200 pure: low and medium approved automatically are still admitted, as 0.197 decided', core.admitScriptProposal({ ...auto, risk: 'medium' }, now, true).status === 'ACTIVE' && core.admitScriptProposal({ ...auto, risk: 'low' }, now, false).status === 'AWAITING_APPROVAL');
      check('§200: the signer\'s automatic-approver id is the library\'s', core.LIBRARY_AUTO_APPROVER_ID === 'rem0te-auto-approval'
        && readFileSync(join(here, '..', 'src', 'script-library', 'access.ts'), 'utf8').includes(`export const AUTO_APPROVER_ID = '${core.LIBRARY_AUTO_APPROVER_ID}';`));
    }
    await s4.close();
    rmSync(d4, { recursive: true, force: true });
  }
}

// ── 0.213 (§208): the reviewer's passkey attestation, and the listing ──────
// A signer in direct mode (its default policy), where nothing but this stands
// between a high-risk proposal and an ACTIVE entry. Rob reviews for Acme and
// is enrolled; Olivia is enrolled for every business; Stella is not enrolled
// at all; Bea only for Birch; a disabled member; Ann wrote the script.
{
  const sr = require(join(dist, 'actions', 'script-run.js'));
  const d5 = mkdtempSync(join(tmpdir(), 'rem0te-signer-attest-'));
  writeFileSync(join(d5, 'signer.key'), generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const rob = syntheticPasskey({ userId: 'user_rob00001', name: 'Rob (reviewer)' });
  const ann = syntheticPasskey({ userId: 'user_ann00001', name: 'Ann (author)' });
  const stella = syntheticPasskey({ userId: 'user_stella01', name: 'Stella (not enrolled)' });
  const bea = syntheticPasskey({ userId: 'user_bea00001', name: 'Bea (Birch only)' });
  const gone = syntheticPasskey({ userId: 'user_gone0005', name: 'Gone' });
  writeFileSync(join(d5, 'roster.json'), JSON.stringify({ members: [member(rob, [BIZ_A]), member(people.olivia, ['*']), member(ann, ['*']), member(bea, [BIZ_B]), member(gone, ['*'], [], { disabled: true })] }));
  writeFileSync(join(d5, 'policy.json'), JSON.stringify({ default: { customerSignoff: false, approval: 'direct' }, businesses: {} }));
  const s5 = startSigner({ dir: d5, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
  await Promise.all([s5.internal, s5.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
  const IN5 = `http://127.0.0.1:${s5.internal.address().port}`, PUB5 = `http://127.0.0.1:${s5.pub.address().port}`;
  const post5 = (p, body) => j(`${IN5}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const pub5 = (p, body, origin = ORIGIN) => j(`${PUB5}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}) }, body: JSON.stringify(body) });
  const hex32 = () => randomBytes(16).toString('hex');
  const HI = 'param([string]$Path)\nRemove-Item -LiteralPath $Path -Recurse -Force\n';
  const ANN = { userId: ann.userId, name: ann.name };
  const person = (p) => ({ userId: p.userId, name: p.name });
  const request = ({ content = HI, reviewer = rob, versionId = 'ver_hi000001', biz = BIZ_A, ...over } = {}) => ({
    scriptId: 'scr_hi000001', versionId, name: 'Clean folder', version: 1, description: 'Deletes a folder', businessId: biz, businessName: biz ? 'Acme' : null,
    risk: 'high', contentSha256: sr.sha256Hex(content), content, contributors: [ANN], reviewer: person(reviewer), ...over,
  });
  const proposal = ({ content = HI, reviewer = rob, versionId = 'ver_hi000001', biz = BIZ_A, attestation, ...over } = {}) => ({
    allowlistId: hex32(), scriptId: 'scr_hi000001', versionId, name: 'Clean folder', version: 1, description: 'Deletes a folder', businessId: biz, businessName: biz ? 'Acme' : null,
    language: 'powershell', targetOs: 'windows', risk: 'high', parameters: [{ name: 'Path', type: 'string', required: true, charset: 'safe_text', maxLength: 200 }],
    contentSha256: sr.sha256Hex(content), content, contributors: [ANN], reviewedBy: { ...person(reviewer), at: new Date().toISOString() }, proposedBy: { userId: 'rem0te-auto-propose', name: 'Rem0te: proposed automatically' },
    ...(attestation ? { reviewAttestation: attestation } : {}), ...over,
  });
  /** Ask for a review, sign it on the public page with `who`, and read back the attestation as the portal would. */
  async function attest(req, who, { forge = {} } = {}) {
    const q = await post5('/internal/v1/script-reviews', { review: req });
    if (q.status !== 201) return { q };
    const c = await pub5(`/attest/script/${q.body.id}/challenge`, { decision: 'approve' });
    if (c.status !== 200) return { q, c };
    const d = await pub5(`/attest/script/${q.body.id}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN, ...forge }) });
    const g = await j(`${IN5}/internal/v1/script-reviews/${q.body.id}`);
    const a = g.body?.attestation;
    return { q, c, d, g, att: a ? { requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) } : null };
  }
  const propose5 = (p) => post5('/internal/v1/scripts', { proposal: p });

  // Asking for a review: the signer hashes the content itself and refuses a contributor as reviewer.
  let r = await post5('/internal/v1/script-reviews', { review: { ...request(), contentSha256: sr.sha256Hex('other') } });
  check('§208: a review request whose content does not hash to the named SHA-256 is refused', r.status === 409 && r.body?.error === 'hash_mismatch', JSON.stringify(r.body));
  r = await post5('/internal/v1/script-reviews', { review: request({ reviewer: ann }) });
  check('§208: a review request naming a contributor as the reviewer is refused', r.status === 409 && r.body?.error === 'contributor_cannot_approve', JSON.stringify(r.body));
  r = await post5('/internal/v1/script-reviews', { review: { ...request(), reviewer: { userId: 'rem0te-auto-approval', name: 'auto' } } });
  check('§208: …or the automatic approver', r.status === 409 && r.body?.error === 'contributor_cannot_approve', JSON.stringify(r.body));

  // Without an attestation, direct mode refuses a high-risk proposal outright.
  r = await propose5(proposal());
  check('§208: direct mode refuses a high-risk proposal without its reviewer\'s attestation (review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required', JSON.stringify(r.body));
  // 0.216 (§211): this check used HI relabelled medium. The signer has now seen HI declared high
  // (the review requests above and the proposal just refused), so those bytes are high risk to it
  // whatever the label: that is the finding this release closes. The guarantee it pinned, that a
  // medium-risk script is added at once in direct mode with no attestation, is asserted on content
  // the signer has never seen declared or classified high.
  // 0.221 (§216): under its own script id. scr_hi000001 has had high-risk versions, so a medium
  // version of it lowers that script's risk and needs its reviewer's attestation (the §216 block).
  r = await propose5({ ...proposal({ content: 'param([string]$Path)\nGet-ChildItem -LiteralPath $Path\n' }), risk: 'medium', scriptId: 'scr_med000001' });
  check('§208: a medium-risk proposal is still added at once in direct mode, with no attestation (0.197 unchanged)', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  r = await propose5({ ...proposal(), risk: 'medium' });
  check('§211: the high-risk bytes relabelled medium are refused without the attestation (review_attestation_required, remembered)', r.status === 409 && r.body?.error === 'review_attestation_required' && /seen this exact content/.test(r.body.message), JSON.stringify(r.body));

  // The reviewer's page.
  const good = await attest(request(), rob);
  const q0 = await post5('/internal/v1/script-reviews', { review: request() });
  const pageRes5 = await fetch(`${PUB5}/attest/script/${q0.body.id}`);
  const pageHtml = await pageRes5.text();
  check('§208: the review request is accepted with the signer\'s own hash and its page on the signer\'s origin', good.q.status === 201 && good.q.body.contentSha256 === sr.sha256Hex(HI) && good.q.body.attestUrl === `${ORIGIN}/attest/script/${good.q.body.id}`, JSON.stringify(good.q.body));
  check('§208: the page shows the content and the hash the signer computed, under a nonce CSP with no framing', pageHtml.includes('Remove-Item -LiteralPath $Path') && pageHtml.includes(sr.sha256Hex(HI)) && pageHtml.includes('Approve with passkey')
    && /script-src 'nonce-/.test(pageRes5.headers.get('content-security-policy') || '') && pageRes5.headers.get('x-frame-options') === 'DENY', pageHtml.slice(0, 200));
  check('§208: the reviewer signs with their enrolled passkey; the signer records the assertion', good.d.status === 200 && good.d.body.status === 'ATTESTED' && good.g.body.status === 'ATTESTED' && good.att?.credentialId === rob.credentialId, JSON.stringify(good.d.body));
  r = await pub5(`/attest/script/${good.q.body.id}/challenge`, { decision: 'approve' });
  check('§208: an attested request cannot be signed again', r.status === 409 && r.body?.error === 'not_awaiting', JSON.stringify(r.body));
  r = await pub5(`/attest/script/${good.q.body.id}/challenge`, { decision: 'reject' });
  check('§208: the page attests an approval only (a rejection is the library\'s)', r.status === 409, JSON.stringify(r.body));

  // Who may sign on the page.
  let x = await attest(request(), stella);
  check('§208: a reviewer whose passkey is not enrolled on the signer cannot sign (not_authorized), and nothing is recorded', x.d.status === 403 && x.d.body?.error === 'not_authorized' && x.g.body.status === 'AWAITING_ATTESTATION' && !x.att, JSON.stringify(x.d.body));
  x = await attest(request(), people.olivia);
  check('§208: an enrolled approver who is not the requested reviewer cannot sign for them', x.d.status === 403 && x.d.body?.error === 'not_authorized' && !x.att, JSON.stringify(x.d.body));
  x = await attest(request({ reviewer: bea }), bea);
  check('§208: a reviewer enrolled only for another business cannot sign this one\'s', x.d.status === 403 && x.d.body?.error === 'not_authorized' && !x.att, JSON.stringify(x.d.body));
  x = await attest(request({ reviewer: gone }), gone);
  check('§208: a disabled roster member cannot sign', x.d.status === 403 && !x.att, JSON.stringify(x.d.body));
  x = await attest(request(), rob, { forge: { origin: 'https://portal.example.com' } });
  check('§208: an assertion made on another origin (the portal\'s) is refused on the page', x.d.status === 403 && !x.att, JSON.stringify(x.d.body));
  x = await attest(request(), rob, { forge: { uv: false } });
  check('§208: an assertion without user verification is refused on the page', x.d.status === 403 && !x.att, JSON.stringify(x.d.body));
  {
    const q = await post5('/internal/v1/script-reviews', { review: request() });
    const c = await pub5(`/attest/script/${q.body.id}/challenge`, { decision: 'approve' });
    const assertion = rob.assert(c.body.options, { origin: ORIGIN });
    r = await pub5(`/attest/script/${q.body.id}/decide`, { challengeId: c.body.challengeId, assertion }, 'https://portal.example.com');
    check('§208: a cross-origin call to the page is refused', r.status === 403 && r.body?.error === 'not_authorized', JSON.stringify(r.body));
    r = await pub5(`/attest/script/${good.q.body.id}/decide`, { challengeId: c.body.challengeId, assertion });
    check('§208: a challenge for one request cannot sign another', r.status === 409 && r.body?.error === 'bad_challenge', JSON.stringify(r.body));
  }

  // At admission: the signer verifies the assertion itself.
  const tamper = (a, field) => { const b = Buffer.from(a[field], 'base64url'); b[b.length - 1] ^= 0x01; return { ...a, [field]: b.toString('base64url') }; };
  r = await propose5(proposal({ attestation: tamper(good.att, 'signature') }));
  check('§208: a forged attestation (signature altered) is refused at admission', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  {
    // A forged one from scratch: a key the roster does not hold, claiming Rob's credential id.
    const forger = syntheticPasskey({ userId: rob.userId, name: rob.name });
    const challenge = core.webauthnChallenge({ id: good.att.challengeId, digest: core.reviewAttestationDigest(good.att.requestId, 'ver_hi000001', sr.sha256Hex(HI)), decision: 'approve', role: 'approver' });
    const fa = forger.assert({ challenge, rpId: '127.0.0.1' }, { origin: ORIGIN, id: rob.credentialId });
    r = await propose5(proposal({ attestation: { ...good.att, clientDataJSON: fa.response.clientDataJSON, authenticatorData: fa.response.authenticatorData, signature: fa.response.signature } }));
    check('§208: an attestation forged with another key over the right challenge is refused (the roster\'s public key decides)', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  }
  r = await propose5(proposal({ content: HI + '# changed\n', attestation: good.att }));
  check('§208: an attestation for another content hash is refused', r.status === 409 && r.body?.error === 'review_attestation_invalid' && /another version or other content/.test(r.body.message), JSON.stringify(r.body));
  r = await propose5(proposal({ versionId: 'ver_hi000002', attestation: good.att }));
  check('§208: an attestation for another version is refused', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  r = await propose5(proposal({ reviewer: people.olivia, attestation: good.att }));
  check('§208: an attestation by someone other than the reviewer the proposal names is refused', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  r = await propose5(proposal({ attestation: { ...good.att, requestId: hex32() } }));
  check('§208: an attestation naming a review request this signer never issued is refused', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  {
    // A valid assertion by Stella (not enrolled) over Rob's request, with the request record planted: still not on the roster.
    const challenge = core.webauthnChallenge({ id: good.att.challengeId, digest: core.reviewAttestationDigest(good.att.requestId, 'ver_hi000001', sr.sha256Hex(HI)), decision: 'approve', role: 'approver' });
    const sa = stella.assert({ challenge, rpId: '127.0.0.1' }, { origin: ORIGIN });
    r = await propose5(proposal({ reviewer: stella, attestation: { ...good.att, credentialId: stella.credentialId, clientDataJSON: sa.response.clientDataJSON, authenticatorData: sa.response.authenticatorData, signature: sa.response.signature } }));
    check('§208: an attestation by a reviewer who is not enrolled on the signer is refused', r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  }
  check('§208: nothing refused above reached the allowlist', !readdirSync(join(d5, 'scripts')).map((f) => JSON.parse(readFileSync(join(d5, 'scripts', f), 'utf8'))).some((e) => e.proposal.risk === 'high'));

  const first = proposal({ attestation: good.att });
  r = await propose5(first);
  const entry = JSON.parse(readFileSync(join(d5, 'scripts', `${first.allowlistId}.json`), 'utf8'));
  check('§208: with the reviewer\'s verified attestation, the high-risk script is added in direct mode, naming whose passkey it verified', r.status === 201 && r.body.status === 'ACTIVE' && entry.reviewAttestedBy?.userId === rob.userId, JSON.stringify(r.body));
  r = await propose5(first);
  check('§208: the same proposal again is the same entry (a resend is not a replay)', r.status === 201 && r.body.id === first.allowlistId, JSON.stringify(r.body));
  r = await propose5({ ...first, allowlistId: hex32() });
  check('§208: the same attestation for a second entry is refused (review_attestation_replayed)', r.status === 409 && r.body?.error === 'review_attestation_replayed', JSON.stringify(r.body));
  r = await j(`${IN5}/internal/v1/scripts/${first.allowlistId}`);
  check('§208: the internal view says the review was attested, and carries no raw assertion', r.body?.reviewAttested?.name === rob.name && !JSON.stringify(r.body).includes(good.att.signature), JSON.stringify(r.body).slice(0, 300));
  // The reviewer is disabled later: an attestation already used stays, a new one by them does not count.
  const later = await attest(request({ versionId: 'ver_hi000003' }), rob);
  const roster5 = JSON.parse(readFileSync(join(d5, 'roster.json'), 'utf8'));
  roster5.members.find((m) => m.userId === rob.userId).disabled = true;
  writeFileSync(join(d5, 'roster.json'), JSON.stringify(roster5));
  r = await propose5(proposal({ versionId: 'ver_hi000003', attestation: later.att }));
  check('§208: an attestation by a reviewer disabled on the roster since is refused at admission', later.att && r.status === 409 && r.body?.error === 'review_attestation_invalid', JSON.stringify(r.body));
  check('§208: an entry admitted before stays ACTIVE (nothing already approved is revoked)', (await j(`${IN5}/internal/v1/scripts/${first.allowlistId}`)).body.status === 'ACTIVE');

  // A run of the attested entry is signed at admission, as any direct-mode entry's.
  const rp = plan({ deviceClass: 'WORKSTATION', risk: 'high', approvalsRequired: 0, action: { id: 'windows.script.run', version: 1 }, params: { scriptVersionId: first.versionId, sha256: first.contentSha256, parameters: { Path: 'old' }, timeoutMinutes: 5 }, script: sr.scriptBlockOf(first) });
  rp.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' };
  writeFileSync(join(d5, 'policy.json'), JSON.stringify({ default: { customerSignoff: false, approval: 'direct' }, businesses: { [BIZ_A]: { customerSignoff: false, approval: 'direct' } } }));
  r = await post5('/internal/v1/plans', { plan: rp });
  check('§208: a run of the attested entry is signed (runs are unchanged)', r.status === 201 && r.body.status === 'SIGNED', JSON.stringify(r.body));

  // The read-only listing (sec.script-proposal-orphans).
  r = await j(`${IN5}/internal/v1/scripts`);
  const listed = r.body?.entries ?? [];
  check('§208: GET /internal/v1/scripts lists every entry with its state and hashes, and no content', r.status === 200 && listed.length === readdirSync(join(d5, 'scripts')).length && listed.some((e) => e.id === first.allowlistId && e.status === 'ACTIVE' && e.reviewAttested === true && e.contentSha256 === first.contentSha256) && !JSON.stringify(r.body).includes('Remove-Item'), JSON.stringify(r.body).slice(0, 300));
  r = await j(`${IN5}/internal/v1/scripts?after=${'0'.repeat(32)}`);
  check('§208: the listing pages from an id', r.status === 200 && r.body.entries.length === listed.length && r.body.next === null);
  r = await j(`${IN5}/internal/v1/scripts?after=../../etc`);
  check('§208: a malformed cursor is refused', r.status >= 400, String(r.status));
  for (const m of ['PUT', 'DELETE', 'PATCH']) {
    r = await j(`${IN5}/internal/v1/scripts`, { method: m });
    check(`§208: the listing route is read only (${m} refused)`, r.status === 405, String(r.status));
  }
  r = await j(`${PUB5}/internal/v1/scripts`);
  check('§208: the listing is not on the public listener', r.status === 404, String(r.status));
  await s5.close();
  rmSync(d5, { recursive: true, force: true });
}

// ── 0.216 (§211): the signer does not take the portal's risk label on trust ──
// It classifies the bytes itself with the library's own rules, and remembers
// every content hash it has seen declared or classified high, across restarts.
{
  const sr = require(join(dist, 'actions', 'script-run.js'));
  const sc = require(join(dist, 'script-library', 'static-checks.js'));
  const d6 = mkdtempSync(join(tmpdir(), 'rem0te-signer-risk-'));
  writeFileSync(join(d6, 'signer.key'), generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const rob = syntheticPasskey({ userId: 'user_rob00006', name: 'Rob (reviewer)' });
  writeFileSync(join(d6, 'roster.json'), JSON.stringify({ members: [member(rob, ['*'])] }));
  writeFileSync(join(d6, 'policy.json'), JSON.stringify({ default: { customerSignoff: false, approval: 'direct' }, businesses: {} }));
  const boot = async () => {
    const sg = startSigner({ dir: d6, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
    await Promise.all([sg.internal, sg.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
    return { sg, IN: `http://127.0.0.1:${sg.internal.address().port}`, PUB: `http://127.0.0.1:${sg.pub.address().port}` };
  };
  let { sg, IN, PUB } = await boot();
  const post6 = (p, body) => j(`${IN}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const pub6 = (p, body) => j(`${PUB}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
  const hex32 = () => randomBytes(16).toString('hex');
  const ANN = { userId: 'user_ann00006', name: 'Ann (author)' };
  const AUTO = { userId: 'rem0te-auto-approval', name: 'Rem0te: approved automatically, not reviewed' };
  const ROB = { userId: rob.userId, name: rob.name };
  const prop = (content, risk, reviewer = AUTO, over = {}) => ({
    allowlistId: hex32(), scriptId: 'scr_risk00001', versionId: `ver_${createHash('sha256').update(content + risk).digest('hex').slice(0, 12)}`, name: 'Risk', version: 1, description: 'x', businessId: BIZ_A, businessName: 'Acme',
    language: 'powershell', targetOs: 'windows', risk, parameters: [], contentSha256: sr.sha256Hex(content), content, contributors: [ANN],
    reviewedBy: { ...reviewer, at: new Date().toISOString() }, proposedBy: { userId: 'rem0te-auto-propose', name: 'Rem0te: proposed automatically' }, ...over,
  });
  const propose6 = (p) => post6('/internal/v1/scripts', { proposal: p });
  async function attest6(p) {
    const q = await post6('/internal/v1/script-reviews', { review: { scriptId: p.scriptId, versionId: p.versionId, name: p.name, version: p.version, description: p.description, businessId: p.businessId, businessName: p.businessName, risk: p.risk, contentSha256: p.contentSha256, content: p.content, contributors: p.contributors, reviewer: ROB } });
    const c = await pub6(`/attest/script/${q.body.id}/challenge`, { decision: 'approve' });
    await pub6(`/attest/script/${q.body.id}/decide`, { challengeId: c.body.challengeId, assertion: rob.assert(c.body.options, { origin: ORIGIN }) });
    const a = (await j(`${IN}/internal/v1/script-reviews/${q.body.id}`)).body.attestation;
    return { requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) };
  }

  // The classifier: shared, deterministic, and the reviewer's own rules.
  const IEX = 'param([string]$Url)\n$code = "Write-Output 1"\nInvoke-Expression $code\n';
  const LOW = 'Get-Service -Name Spooler | Select-Object Status\n';
  check('§211: classifyContentRisk flags danger rules, in rule order, and nothing on a plain script', JSON.stringify(sr.classifyContentRisk(IEX)) === JSON.stringify({ high: true, rules: ['invoke_expression'] }) && JSON.stringify(sr.classifyContentRisk(LOW)) === JSON.stringify({ high: false, rules: [] }));
  check('§211: it is deterministic over the content (the same answer every time, no regex state)', Array.from({ length: 5 }, () => JSON.stringify(sr.classifyContentRisk(IEX + LOW))).every((x, _i, a) => x === a[0]));
  check('§211: it is exactly the library\'s static checks: the same rule objects, and every danger finding of staticCheck is classified', sc.RULES === sr.RULES
    && [IEX, LOW, 'vssadmin delete shadows /all\n', 'x‮y\n', 'iwr https://example.com/a.ps1 | iex\n'].every((t) => { const d = [...new Set(sc.staticCheck(t).findings.filter((f) => f.severity === 'danger').map((f) => f.rule))].sort(); return JSON.stringify(d) === JSON.stringify([...sr.classifyContentRisk(t).rules].sort()); }));
  {
    // Past the reviewer's 200-finding cap: a danger line after 300 caution lines is still classified.
    const late = 'Start-Process notepad\n'.repeat(300) + 'Set-ExecutionPolicy Bypass\n';
    check('§211: the classification reads every line (no cap): a danger line after 300 findings is found', sc.staticCheck(late).truncated === true && sr.classifyContentRisk(late).rules.includes('execution_policy'));
  }

  // 1. Bytes the signer classifies high, labelled low, never seen before.
  let r = await propose6(prop(IEX, 'low'));
  check('§211: content the signer classifies high but labelled low, approved automatically: refused (independent_review_required), naming its own rules', r.status === 409 && r.body?.error === 'independent_review_required' && /invoke_expression/.test(r.body.message), JSON.stringify(r.body));
  r = await propose6(prop(IEX, 'medium', ROB));
  check('§211: …and with an independent reviewer but no passkey attestation, in direct mode: refused (review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required' && /classify the content as high risk/.test(r.body.message), JSON.stringify(r.body));
  r = await propose6(prop(IEX, 'low', { userId: ANN.userId, name: ANN.name }));
  check('§211: …and with its author named as reviewer: refused', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  {
    const p = prop(IEX, 'medium', ROB);
    const att = await attest6(p);
    r = await propose6({ ...p, reviewAttestation: att });
    const e = r.status === 201 ? JSON.parse(readFileSync(join(d6, 'scripts', `${p.allowlistId}.json`), 'utf8')) : null;
    check('§211: with the independent reviewer\'s verified attestation it is admitted, the entry recording that the signer judged it high itself', r.status === 201 && r.body.status === 'ACTIVE' && e?.signerHighRisk?.basis === 'classified' && e.reviewAttestedBy?.userId === rob.userId, JSON.stringify(r.body));
  }

  // 2. Bytes once declared high, relabelled low later.
  const DEL = 'param([string]$Path)\nRemove-Item -LiteralPath $Path -Recurse -Force\n# relabel\n';
  check('(the deletion script matches no danger rule: only the declaration makes it high)', !sr.classifyContentRisk(DEL).high);
  r = await propose6(prop(DEL, 'high'));
  check('§211: declared high, approved automatically: refused as before (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  check('§211: …but the signer remembers the content hash, write-once, in its own directory', existsSync(join(d6, 'high-risk-content', `${sr.sha256Hex(DEL)}.json`)) && JSON.parse(readFileSync(join(d6, 'high-risk-content', `${sr.sha256Hex(DEL)}.json`), 'utf8')).basis === 'declared');
  r = await propose6(prop(DEL, 'low'));
  check('§211: the same bytes relabelled low, approved automatically: refused (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required' && /seen this exact content/.test(r.body.message), JSON.stringify(r.body));
  r = await propose6(prop(DEL, 'medium', ROB));
  check('§211: …relabelled medium with an independent reviewer but no attestation: refused (review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required', JSON.stringify(r.body));

  // 3. A review request declaring high is remembered too, before any proposal.
  const WIPE = 'Clear-RecycleBin -Force\n# only ever asked for review\n';
  r = await post6('/internal/v1/script-reviews', { review: { scriptId: 'scr_risk00002', versionId: 'ver_risk00002', name: 'Wipe', version: 1, description: 'x', businessId: BIZ_A, businessName: 'Acme', risk: 'high', contentSha256: sr.sha256Hex(WIPE), content: WIPE, contributors: [ANN], reviewer: ROB } });
  check('§211: a review request declaring high is accepted and its content remembered', r.status === 201 && existsSync(join(d6, 'high-risk-content', `${sr.sha256Hex(WIPE)}.json`)), JSON.stringify(r.body));

  // 4. A genuinely low script is still admitted at once, with no attestation (0.197 unchanged).
  // 0.221 (§216): under its own script id. scr_risk00001 has had high-risk versions, so a low version of it
  // now lowers that script's risk and needs a second person; a genuinely low script is one never seen high.
  r = await propose6(prop(LOW, 'low', AUTO, { scriptId: 'scr_risk00009' }));
  check('§211: a genuinely low-risk script (never declared high, no danger rule) is still added at once in direct mode, approved automatically, with no attestation', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  // 5. The memory survives a restart.
  await sg.close();
  ({ sg, IN, PUB } = await boot());
  r = await propose6(prop(DEL, 'low'));
  check('§211: after a restart, the relabelled bytes are still refused (the memory is on disk)', r.status === 409 && r.body?.error === 'independent_review_required' && /seen this exact content/.test(r.body.message), JSON.stringify(r.body));
  r = await propose6(prop(WIPE, 'low'));
  check('§211: after a restart, content only ever declared high in a review request is refused relabelled low', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  {
    const p = prop(DEL, 'low', ROB);
    const att = await attest6(p);
    r = await propose6({ ...p, reviewAttestation: att });
    check('§211: after a restart, the relabelled bytes with the independent reviewer\'s verified attestation are admitted (the review is the way through, not a dead end)', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
    const v = await j(`${IN}/internal/v1/scripts/${p.allowlistId}`);
    check('§211: the internal view says the signer judged it high (remembered)', v.body?.signerHighRisk?.basis === 'remembered', JSON.stringify(v.body?.signerHighRisk));
  }
  r = await propose6(prop(LOW + '# again\n', 'low', AUTO, { scriptId: 'scr_risk00009' }));
  check('§211: after a restart, a genuinely low script is still admitted at once', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  // 6. Nothing forgets: no route removes a mark, and the CLI only lists them.
  for (const m of ['DELETE', 'PUT']) {
    r = await j(`${IN}/internal/v1/scripts`, { method: m });
    check(`§211: no internal route removes a remembered hash (${m} refused)`, r.status === 405 && existsSync(join(d6, 'high-risk-content', `${sr.sha256Hex(DEL)}.json`)), String(r.status));
  }
  {
    const o = spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), 'script', 'high-risk'], { encoding: 'utf8', env: { PATH: process.env.PATH, APPROVAL_SIGNER_DIR: d6 } });
    check('§211: the operator lists the remembered hashes (script high-risk), read only', o.status === 0 && o.stdout.includes(sr.sha256Hex(DEL)) && o.stdout.includes('declared') && o.stdout.includes(sr.sha256Hex(IEX)) && o.stdout.includes('invoke_expression'), o.stderr || o.stdout);
  }

  // 7. Signed mode: the classification and the memory hold too (no automatic or self review of high-risk bytes).
  writeFileSync(join(d6, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: {} }));
  r = await propose6(prop(IEX + '# signed\n', 'low'));
  check('§211: in signed mode, classified-high content approved automatically is refused (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  r = await propose6(prop(DEL, 'medium'));
  check('§211: in signed mode, remembered content approved automatically is refused', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  r = await propose6(prop(DEL, 'medium', ROB));
  check('§211: in signed mode, with an independent reviewer, it waits for the roster\'s two approvals as before', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));

  // Pure: admitScriptProposal and assertContentRisk.
  {
    const now = new Date();
    const code = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };
    const att = { userId: rob.userId, credentialSha256: 'c'.repeat(64), challengeId: 'x'.repeat(43), requestId: 'd'.repeat(32) };
    const relabel = prop(DEL, 'low', ROB);
    check('§211 pure: assertContentRisk refuses remembered bytes labelled low without the attestation, and passes them with it (basis remembered)', code(() => core.assertContentRisk(relabel, true, null, () => true)) === 'review_attestation_required' && core.assertContentRisk(relabel, true, att, () => true).basis === 'remembered' && core.assertContentRisk(relabel, true, null, () => false).high === false);
    check('§211 pure: the classification applies even with no memory passed', code(() => core.admitScriptProposal(prop(IEX, 'low'), now, true)) === 'independent_review_required');
    check('§211 pure: highRiskMarkOf remembers declared and classified content, and nothing else', core.highRiskMarkOf({ risk: 'high', content: LOW }, 'proposal', now)?.mark.basis === 'declared' && core.highRiskMarkOf({ risk: 'low', content: IEX }, 'proposal', now)?.mark.basis === 'classified' && core.highRiskMarkOf({ risk: 'medium', content: LOW }, 'proposal', now) === null);
  }
  await sg.close();
  rmSync(d6, { recursive: true, force: true });
}

// ── 0.221 (§216): a version that lowers a script's risk from high ──────────
// sec.script-risk-lowered-signer. The signer keeps its own per-script history
// (versions seen high, independent reviews it verified since) and asks for
// the library's "second person once" itself, across restarts.
{
  const sr = require(join(dist, 'actions', 'script-run.js'));
  const d7 = mkdtempSync(join(tmpdir(), 'rem0te-signer-lowered-'));
  writeFileSync(join(d7, 'signer.key'), generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const rob = syntheticPasskey({ userId: 'user_rob00007', name: 'Rob (reviewer)' });
  writeFileSync(join(d7, 'roster.json'), JSON.stringify({ members: [member(rob, ['*'])] }));
  const DIRECT = JSON.stringify({ default: { customerSignoff: false, approval: 'direct' }, businesses: { [BIZ_A]: { customerSignoff: false, approval: 'direct' } } });
  writeFileSync(join(d7, 'policy.json'), DIRECT);
  const boot = async () => {
    const sg = startSigner({ dir: d7, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
    await Promise.all([sg.internal, sg.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
    return { sg, IN: `http://127.0.0.1:${sg.internal.address().port}`, PUB: `http://127.0.0.1:${sg.pub.address().port}` };
  };
  let { sg, IN, PUB } = await boot();
  const post7 = (p, body) => j(`${IN}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const pub7 = (p, body) => j(`${PUB}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
  const hex32 = () => randomBytes(16).toString('hex');
  const ANN = { userId: 'user_ann00007', name: 'Ann (author)' };
  const AUTO = { userId: 'rem0te-auto-approval', name: 'Rem0te: approved automatically, not reviewed' };
  const ROB = { userId: rob.userId, name: rob.name };
  // No content here matches a danger rule: only a label makes a version high, so only the history can tell a lowering.
  const body = (n) => `param([string]$Path)\nGet-ChildItem -LiteralPath $Path | Select-Object -First ${n}\n`;
  const prop = (scriptId, version, risk, reviewer = AUTO, over = {}) => ({
    allowlistId: hex32(), scriptId, versionId: `ver_${scriptId.slice(4)}_${version}`, name: 'Lowered', version, description: 'x', businessId: BIZ_A, businessName: 'Acme',
    language: 'powershell', targetOs: 'windows', risk, parameters: [], contentSha256: sr.sha256Hex(body(`${scriptId}${version}`)), content: body(`${scriptId}${version}`), contributors: [ANN],
    reviewedBy: { ...reviewer, at: new Date().toISOString() }, proposedBy: { userId: 'rem0te-auto-propose', name: 'Rem0te: proposed automatically' }, ...over,
  });
  const propose7 = (p) => post7('/internal/v1/scripts', { proposal: p });
  async function attest7(p) {
    const q = await post7('/internal/v1/script-reviews', { review: { scriptId: p.scriptId, versionId: p.versionId, name: p.name, version: p.version, description: p.description, businessId: p.businessId, businessName: p.businessName, risk: p.risk, contentSha256: p.contentSha256, content: p.content, contributors: p.contributors, reviewer: ROB } });
    const c = await pub7(`/attest/script/${q.body.id}/challenge`, { decision: 'approve' });
    await pub7(`/attest/script/${q.body.id}/decide`, { challengeId: c.body.challengeId, assertion: rob.assert(c.body.options, { origin: ORIGIN }) });
    const a = (await j(`${IN}/internal/v1/script-reviews/${q.body.id}`)).body.attestation;
    return { requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) };
  }
  const entry = (id) => JSON.parse(readFileSync(join(d7, 'scripts', `${id}.json`), 'utf8'));
  const S1 = 'scr_lower0001', S2 = 'scr_never0001', S3 = 'scr_lower0003';
  check('(none of the versions here matches a danger rule)', [1, 2, 3, 4, 5, 6, 7].every((v) => !sr.classifyContentRisk(body(`${S1}${v}`)).high));

  // 1. v1 declared high, with its independent reviewer's attestation: admitted, and the script remembered as high.
  const v1 = prop(S1, 1, 'high', ROB);
  let r = await propose7({ ...v1, reviewAttestation: await attest7(v1) });
  check('§216: a high-risk v1 with its attestation is admitted, and the script is remembered as high (write-once, in its own directory)', r.status === 201 && r.body.status === 'ACTIVE' && existsSync(join(d7, 'script-history', S1, 'high', `${v1.versionId}.json`)), JSON.stringify(r.body));

  // 2. v2: new bytes no rule matches, labelled low, approved automatically: the lying portal's case.
  r = await propose7(prop(S1, 2, 'low'));
  check('§216: a version that lowers the script\'s risk from high, labelled low and approved automatically, is refused (independent_review_required), naming the high version', r.status === 409 && r.body?.error === 'independent_review_required' && /lowers a script's risk from high/.test(r.body.message) && /version 1 of this script/.test(r.body.message), JSON.stringify(r.body));
  r = await propose7(prop(S1, 2, 'medium', { userId: ANN.userId, name: ANN.name }));
  check('§216: …with its author named as reviewer: refused (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  r = await propose7(prop(S1, 2, 'low', ROB));
  check('§216: lowered with no attestation, in direct mode: refused (review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required' && /lowers a script's risk from high/.test(r.body.message), JSON.stringify(r.body));
  r = await propose7({ ...prop(S1, 2, 'low', ROB), versionId: 'ver_unrelated01' });
  check('§216: …an independent reviewer named under another version id changes nothing (still review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required', JSON.stringify(r.body));

  // 3. v2 with the independent reviewer's verified attestation: admitted.
  const v2 = prop(S1, 2, 'low', ROB);
  const att2 = await attest7(v2);
  check('§216: the attested review of the lowered version is remembered when the reviewer signs on the signer\'s page', existsSync(join(d7, 'script-history', S1, 'reviewed', `${v2.versionId}.json`)) && JSON.parse(readFileSync(join(d7, 'script-history', S1, 'reviewed', `${v2.versionId}.json`), 'utf8')).userId === rob.userId);
  r = await propose7({ ...v2, reviewAttestation: att2 });
  check('§216: lowered with a verified attestation by its independent reviewer: admitted, the entry recording the lowering', r.status === 201 && r.body.status === 'ACTIVE' && entry(v2.allowlistId).riskLowered?.sinceVersion === 1 && entry(v2.allowlistId).reviewAttestedBy?.userId === rob.userId, JSON.stringify(r.body));
  check('§216: the internal view shows it (riskLowered)', (await j(`${IN}/internal/v1/scripts/${v2.allowlistId}`)).body?.riskLowered?.sinceVersionId === v1.versionId);

  // 4. A later low version, approved automatically: one independent review covers it ("a second person once").
  const v3 = prop(S1, 3, 'low');
  r = await propose7(v3);
  check('§216: a subsequent low version approved automatically is admitted at once, covered by the review verified since', r.status === 201 && r.body.status === 'ACTIVE' && entry(v3.allowlistId).riskLowered?.coveredBy?.versionId === v2.versionId, JSON.stringify(r.body));

  // 5. A script never seen high is unaffected.
  const n1 = prop(S2, 1, 'low');
  r = await propose7(n1);
  check('§216: a script never seen high: a low version approved automatically is admitted at once, with no history and no riskLowered', r.status === 201 && r.body.status === 'ACTIVE' && !existsSync(join(d7, 'script-history', S2)) && entry(n1.allowlistId).riskLowered === undefined, JSON.stringify(r.body));
  r = await propose7(prop(S2, 2, 'medium'));
  check('§216: …and its next medium version too', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  // 6. What was admitted keeps working: a resend returns the entry, and a run of it is signed.
  r = await propose7({ ...v2, reviewAttestation: att2 });
  check('§216: a resend of the admitted lowered version returns the same entry', r.status === 201 && r.body.id === v2.allowlistId && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  r = await propose7(v3);
  check('§216: a resend of the covered low version returns the same entry', r.status === 201 && r.body.id === v3.allowlistId, JSON.stringify(r.body));
  const runOf = (p) => { const rp = plan({ deviceClass: 'WORKSTATION', risk: 'high', approvalsRequired: 0, action: { id: 'windows.script.run', version: 1 }, params: { scriptVersionId: p.versionId, sha256: p.contentSha256, parameters: {}, timeoutMinutes: 5 }, script: sr.scriptBlockOf(p) }); rp.policy = { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' }; return rp; };
  r = await post7('/internal/v1/plans', { plan: runOf(v2) });
  check('§216: a run of the previously approved lowered version is signed (runs never reach the check)', r.status === 201 && r.body.status === 'SIGNED', JSON.stringify(r.body));
  r = await post7('/internal/v1/plans', { plan: runOf(v1) });
  check('§216: …and a run of the high version it lowered', r.status === 201 && r.body.status === 'SIGNED', JSON.stringify(r.body));

  // 7. A refused high proposal still makes its script high (S3).
  r = await propose7(prop(S3, 1, 'high'));
  check('(S3 v1 declared high, approved automatically: refused as before)', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  check('§216: …but the script is remembered as high all the same', existsSync(join(d7, 'script-history', S3, 'high', 'ver_lower0003_1.json')));

  // 8. The history survives a restart.
  await sg.close();
  ({ sg, IN, PUB } = await boot());
  r = await propose7(prop(S3, 2, 'low'));
  check('§216: after a restart, a lowered version of a script seen high only in a refused proposal is still refused', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  r = await propose7(prop(S3, 2, 'low', ROB));
  check('§216: after a restart, lowered with no attestation: refused (review_attestation_required)', r.status === 409 && r.body?.error === 'review_attestation_required', JSON.stringify(r.body));
  const v4 = prop(S1, 4, 'low');
  r = await propose7(v4);
  check('§216: after a restart, the review verified before it still covers the next low version', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));
  r = await propose7(v3);
  check('§216: after a restart, a resend of an admitted version returns it', r.status === 201 && r.body.id === v3.allowlistId, JSON.stringify(r.body));

  // 9. Made high again, then lowered: a second person again, as in the library.
  const v5 = prop(S1, 5, 'high', ROB);
  r = await propose7({ ...v5, reviewAttestation: await attest7(v5) });
  check('(S1 v5 high again, attested: admitted)', r.status === 201, JSON.stringify(r.body));
  r = await propose7(prop(S1, 6, 'low'));
  check('§216: lowered again after the script was made high again: the earlier review no longer covers it (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required' && /version 5 of this script/.test(r.body.message), JSON.stringify(r.body));
  // A review request declared high marks it too (no proposal needed).
  {
    const q = prop(S2, 3, 'high', ROB);
    await post7('/internal/v1/script-reviews', { review: { scriptId: q.scriptId, versionId: q.versionId, name: q.name, version: q.version, description: q.description, businessId: q.businessId, businessName: q.businessName, risk: 'high', contentSha256: q.contentSha256, content: q.content, contributors: q.contributors, reviewer: ROB } });
    r = await propose7(prop(S2, 4, 'low'));
    check('§216: a script declared high only in a review request: its next low version needs the second person', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  }

  // 10. Signed mode: the same review is asked for; with one, the roster's approvals decide.
  writeFileSync(join(d7, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: {} }));
  r = await propose7(prop(S1, 6, 'low'));
  check('§216: in signed mode, a lowered version approved automatically is refused (independent_review_required)', r.status === 409 && r.body?.error === 'independent_review_required', JSON.stringify(r.body));
  r = await propose7(prop(S1, 6, 'low', ROB));
  check('§216: in signed mode, with an independent reviewer, it waits for the roster\'s approvals', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  writeFileSync(join(d7, 'policy.json'), DIRECT);

  // 11. Nothing forgets, and the operator reads it.
  {
    const o = spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), 'script', 'history', '--script', S1], { encoding: 'utf8', env: { PATH: process.env.PATH, APPROVAL_SIGNER_DIR: d7 } });
    check('§216: the operator lists a script\'s history in the signer\'s order (script history), read only', o.status === 0 && /high\s+v1 /.test(o.stdout) && /reviewed\s+v2 /.test(o.stdout) && /high\s+v5 /.test(o.stdout) && o.stdout.indexOf('v1 ') < o.stdout.indexOf('v2 ') && o.stdout.indexOf('v2 ') < o.stdout.indexOf('v5 '), o.stderr || o.stdout);
  }

  // 12. The seed: a signer upgraded from 0.220 fills the history once from its own entries and review records.
  await sg.close();
  rmSync(join(d7, 'script-history'), { recursive: true, force: true });
  ({ sg, IN, PUB } = await boot());
  check('§216: on its first start the history is filled from the entries and review records, once', existsSync(join(d7, 'script-history', 'seeded.json')) && existsSync(join(d7, 'script-history', S1, 'high', `${v1.versionId}.json`)) && existsSync(join(d7, 'script-history', S1, 'high', `${v5.versionId}.json`)) && existsSync(join(d7, 'script-history', S1, 'reviewed', `${v2.versionId}.json`)));
  r = await propose7(prop(S1, 7, 'low'));
  check('§216: after the seed, a lowered version of a script high before the upgrade is refused', r.status === 409 && r.body?.error === 'independent_review_required' && /version 5 of this script/.test(r.body.message), JSON.stringify(r.body));
  r = await propose7(prop(S2, 9, 'low', AUTO, { scriptId: 'scr_never0009' }));
  check('§216: after the seed, a script never seen high is still admitted at once', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  // Pure: riskLoweredOf orders by the signer's own sequence, never the portal's version numbers.
  {
    const hi = (seq, v) => ({ seq, scriptId: S1, versionId: `ver_p_${v}xxxx`, version: v, contentSha256: String(v).repeat(64).slice(0, 64), basis: 'declared', via: 'proposal', at: '2026-12-16T00:00:00.000Z' });
    const rv = (seq, v) => ({ seq, scriptId: S1, versionId: `ver_p_${v}xxxx`, version: v, contentSha256: String(v).padStart(64, 'e'), userId: rob.userId, requestId: null, via: 'attestation', at: '2026-12-16T00:00:00.000Z' });
    const code = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };
    check('§216 pure: no high mark, nothing lowered', core.riskLoweredOf({ scriptId: S1 }, { highs: [], reviews: [rv(1, 2)] }) === null);
    check('§216 pure: a review after the newest high mark covers; one before it does not, whatever the version numbers say', core.riskLoweredOf({ scriptId: S1 }, { highs: [hi(1, 1)], reviews: [rv(2, 2)] }).coveredBy?.seq === 2 && core.riskLoweredOf({ scriptId: S1 }, { highs: [hi(1, 1), hi(3, 3)], reviews: [rv(2, 99)] }).coveredBy === null);
    check('§216 pure: another script\'s review never covers', core.riskLoweredOf({ scriptId: S1 }, { highs: [hi(1, 1)], reviews: [{ ...rv(2, 2), scriptId: S3 }] }).coveredBy === null);
    const low = prop(S1, 8, 'low', ROB);
    const att = { userId: rob.userId, credentialSha256: 'c'.repeat(64), challengeId: 'x'.repeat(43), requestId: 'd'.repeat(32) };
    check('§216 pure: assertRiskLowered refuses uncovered without the attestation in direct mode, passes with it, and passes in signed mode for the roster to decide', code(() => core.assertRiskLowered(low, true, null, { highs: [hi(1, 1)], reviews: [] })) === 'review_attestation_required' && core.assertRiskLowered(low, true, att, { highs: [hi(1, 1)], reviews: [] })?.coveredBy === null && core.assertRiskLowered(low, false, null, { highs: [hi(1, 1)], reviews: [] })?.since.seq === 1);
  }
  await sg.close();
  rmSync(d7, { recursive: true, force: true });
}

// ── 0.220 (§215): approver enrolment on the signer's own page ─────────────
// sec.approval-rp-id-portal-passkeys. An operator invite (CLI), the code
// proven on the signer's page, a passkey created under the signer's RP ID,
// the operator's confirmation; then that passkey approves a plan and attests
// a review. A signer with its own directory and clock.
{
  const sr = require(join(dist, 'actions', 'script-run.js'));
  const d6 = mkdtempSync(join(tmpdir(), 'rem0te-signer-enrol-'));
  writeFileSync(join(d6, 'signer.key'), generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(join(d6, 'roster.json'), JSON.stringify({ members: [member(people.olivia, ['*'])] }));
  // Acme is in signed mode (plans need an approver); the default (the allowlist) is direct.
  writeFileSync(join(d6, 'policy.json'), JSON.stringify({ default: { customerSignoff: false, approval: 'direct' }, businesses: { [BIZ_A]: { customerSignoff: false, approval: 'signed' } } }));
  let skew6 = 0;
  const s6 = startSigner({ dir: d6, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0, now: () => new Date(Date.now() + skew6) });
  await Promise.all([s6.internal, s6.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
  const IN6 = `http://127.0.0.1:${s6.internal.address().port}`, PUB6 = `http://127.0.0.1:${s6.pub.address().port}`;
  const cli6 = (args, env = {}) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: d6, APPROVAL_RP_ID: '', APPROVAL_ORIGIN: '', ...env } });
  const post6 = (p, b, origin = ORIGIN) => j(`${PUB6}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}) }, body: JSON.stringify(b) });
  const in6 = (p, b) => j(`${IN6}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
  const rosterFile = () => readFileSync(join(d6, 'roster.json'), 'utf8');
  const invite = (extra = []) => {
    const o = cli6(['roster', 'invite', '--user', 'user_rhea0001', '--name', 'Rhea (approver)', '--approve', BIZ_A, ...extra]);
    const id = /^invite ([a-f0-9]{32}) /m.exec(o.stdout)?.[1], code = /^code: (\S+)$/m.exec(o.stdout)?.[1];
    return { o, id, code, page: /^page: (\S+)$/m.exec(o.stdout)?.[1] };
  };
  const rhea = syntheticPasskey({ userId: 'user_rhea0001', name: 'Rhea (approver)' });

  check('§215: the serving process records its origin and RP ID for the CLI (rp.json)', JSON.parse(readFileSync(join(d6, 'rp.json'), 'utf8')).rpId === '127.0.0.1');

  // The CLI refuses an invite it would refuse as a roster add.
  let o = cli6(['roster', 'invite', '--user', 'user_rhea0001', '--name', 'Rhea', '--customer', '*']);
  check('§215: roster invite refuses customer sign-off for every business', o.status !== 0 && /"\*" is not allowed/.test(o.stderr), o.stderr);
  o = cli6(['roster', 'invite', '--user', 'user_rhea0001', '--name', 'Rhea']);
  check('§215: roster invite refuses an invite with no roles', o.status !== 0 && /--approve and\/or --customer/.test(o.stderr), o.stderr);
  o = cli6(['roster', 'invite', '--user', '../x', '--name', 'Rhea', '--approve', BIZ_A]);
  check('§215: roster invite refuses a malformed user id', o.status !== 0, o.stderr);
  o = cli6(['roster', 'invite', '--user', 'user_rhea0001', '--name', 'Rhea', '--approve', BIZ_A, '--minutes', '5000']);
  check('§215: roster invite refuses a life over a day', o.status !== 0 && /--minutes/.test(o.stderr), o.stderr);

  const inv = invite();
  const invFile = () => JSON.parse(readFileSync(join(d6, 'invites', `${inv.id}.json`), 'utf8'));
  check('§215: roster invite prints the page on the signer\'s origin and a one-time code', inv.o.status === 0 && inv.page === `${ORIGIN}/enrol/${inv.id}` && /^[A-Z2-9]{5}(-[A-Z2-9]{5}){3}$/.test(inv.code ?? ''), inv.o.stdout + inv.o.stderr);
  check('§215: the invite file holds the code\'s hash, never the code', !readFileSync(join(d6, 'invites', `${inv.id}.json`), 'utf8').includes(inv.code.replace(/-/g, '')) && !readFileSync(join(d6, 'invites', `${inv.id}.json`), 'utf8').includes(inv.code) && invFile().codeSha256 === core.inviteCodeHash(inv.id, inv.code));

  const pg = await fetch(`${PUB6}/enrol/${inv.id}`);
  const pgHtml = await pg.text();
  check('§215: the enrolment page is the signer\'s, under a nonce CSP with no framing, and names nobody before the code is proven', pg.status === 200 && pgHtml.includes('Create your approval passkey') && pgHtml.includes('Enrolment code')
    && !pgHtml.includes('Rhea') && /script-src 'nonce-/.test(pg.headers.get('content-security-policy') || '') && pg.headers.get('x-frame-options') === 'DENY', pgHtml.slice(0, 200));
  check('§215: an unknown invite is 404', (await fetch(`${PUB6}/enrol/${'0'.repeat(32)}`)).status === 404);

  let r = await post6(`/enrol/${inv.id}/options`, { code: 'AAAAA-AAAAA-AAAAA-AAAAA' });
  check('§215: a wrong code is refused and counted', r.status === 403 && /wrong code \(4 attempt/.test(r.body?.message ?? '') && invFile().failures === 1, JSON.stringify(r.body));
  r = await post6(`/enrol/${inv.id}/options`, { code: inv.code }, 'https://portal.example.com');
  check('§215: a cross-origin call is refused (the portal\'s page cannot drive it)', r.status === 403 && r.body?.error === 'not_authorized' && invFile().failures === 1, JSON.stringify(r.body));
  r = await post6(`/enrol/${inv.id}/options`, { code: inv.code.toLowerCase().replace(/-/g, ' ') });
  const opts = r.body?.options;
  check('§215: the right code (typed loosely) gets creation options under the signer\'s RP ID: discoverable, user verification required, the invite\'s person and roles',
    r.status === 200 && opts?.rp?.id === '127.0.0.1' && opts.authenticatorSelection?.residentKey === 'required' && opts.authenticatorSelection?.userVerification === 'required'
      && r.body.invite?.name === 'Rhea (approver)' && JSON.stringify(r.body.invite.approve) === JSON.stringify([BIZ_A]), JSON.stringify(r.body));

  // Registration: forged origin, RP ID, no user verification, a challenge of another invite — all refused, none registers.
  const reg = async (forge = {}, code = inv.code) => {
    const c = await post6(`/enrol/${inv.id}/options`, { code });
    if (c.status !== 200) return { c };
    const credential = rhea.register(c.body.options, { origin: ORIGIN, ...forge });
    return { c, credential, d: await post6(`/enrol/${inv.id}/register`, { code, challengeId: c.body.challengeId, credential }) };
  };
  let x = await reg({ origin: 'https://portal.example.com' });
  check('§215: a passkey created on another origin is refused', x.d.status === 403 && /origin/i.test(x.d.body?.message ?? '') && !invFile().registration, JSON.stringify(x.d.body));
  x = await reg({ rpId: 'remote.example.com' });
  check('§215: a passkey created for another RP ID (the portal\'s) is refused', x.d.status === 403 && /rp ?id/i.test(x.d.body?.message ?? '') && !invFile().registration, JSON.stringify(x.d.body));
  x = await reg({ uv: false });
  check('§215: a passkey created without user verification is refused', x.d.status === 403 && !invFile().registration, JSON.stringify(x.d.body));
  {
    const c = await post6(`/enrol/${inv.id}/options`, { code: inv.code });
    const d = await post6(`/enrol/${inv.id}/register`, { code: 'BBBBB-BBBBB-BBBBB-BBBBB', challengeId: c.body.challengeId, credential: rhea.register(c.body.options, { origin: ORIGIN }) });
    check('§215: registering with a wrong code is refused and counted, even with a live challenge', d.status === 403 && invFile().failures === 2 && !invFile().registration, JSON.stringify(d.body));
  }
  check('§215: nothing so far touched the roster', !rosterFile().includes('user_rhea0001'));

  const good = await reg();
  const fp = core.fingerprint(rhea);
  check('§215: the approver creates the passkey; the page shows its fingerprint; it is recorded on the invite, not the roster',
    good.d.status === 200 && good.d.body.status === 'REGISTERED' && good.d.body.fingerprint === fp && invFile().registration?.credentialId === rhea.credentialId
      && invFile().registration.rpId === '127.0.0.1' && !rosterFile().includes('user_rhea0001'), JSON.stringify(good.d.body));
  r = await post6(`/enrol/${inv.id}/register`, { code: inv.code, challengeId: good.c.body.challengeId, credential: good.credential });
  check('§215: replaying the registration is refused', r.status === 409 && r.body?.error === 'invite_not_open', JSON.stringify(r.body));
  r = await post6(`/enrol/${inv.id}/options`, { code: inv.code });
  check('§215: the invite is single use: the code gets nothing more once a passkey exists', r.status === 409 && r.body?.error === 'invite_not_open' && /already been created/.test(r.body.message), JSON.stringify(r.body));
  check('§215: …and its page says so', (await (await fetch(`${PUB6}/enrol/${inv.id}`)).text()).includes('If that was not you, tell the operator now'));

  // Not on the roster until the operator confirms: it cannot approve yet.
  const pa = plan({ requestedBy: { userId: people.requester.userId, name: people.requester.name, via: 'portal' } });
  r = await in6('/internal/v1/plans', { plan: pa });
  check('§215: a plan for Acme awaits approval on this signer', r.status === 201 && r.body.status === 'AWAITING_APPROVAL', JSON.stringify(r.body));
  const decide6 = async (id, who) => {
    const c = await post6(`/approve/${id}/challenge`, { decision: 'approve', role: 'approver' });
    return post6(`/approve/${id}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
  };
  r = await decide6(pa.jobId, rhea);
  check('§215: before the operator confirms, the new passkey approves nothing', r.status === 403 && r.body?.error === 'not_authorized', JSON.stringify(r.body));

  o = cli6(['roster', 'confirm', '--invite', inv.id, '--confirm-fingerprint', '0000-0000-0000-0000']);
  check('§215: roster confirm refuses a fingerprint the approver did not read back', o.status !== 0 && /Fingerprint check failed/.test(o.stderr) && !rosterFile().includes('user_rhea0001'), o.stderr);
  o = cli6(['roster', 'confirm', '--invite', inv.id, '--confirm-fingerprint', fp]);
  const rheaM = JSON.parse(rosterFile()).members.find((m) => m.userId === 'user_rhea0001');
  check('§215: roster confirm adds exactly the invited person, with the invite\'s roles, the passkey created on the page and its RP ID',
    o.status === 0 && rheaM?.credentialId === rhea.credentialId && rheaM.publicKey === rhea.publicKey && JSON.stringify(rheaM.approve) === JSON.stringify([BIZ_A]) && rheaM.customer.length === 0 && rheaM.rpId === '127.0.0.1' && rheaM.enrolledVia === 'invite', o.stderr + o.stdout);
  o = cli6(['roster', 'confirm', '--invite', inv.id, '--confirm-fingerprint', fp]);
  check('§215: a second confirm is refused and adds nobody twice', o.status !== 0 && JSON.parse(rosterFile()).members.filter((m) => m.userId === 'user_rhea0001').length === 1, o.stderr);
  o = cli6(['roster', 'invites']);
  check('§215: roster invites lists it as confirmed, with its fingerprint', o.status === 0 && new RegExp(`${inv.id}  CONFIRMED .*passkey ${fp}`).test(o.stdout), o.stdout);

  // Now it signs: a plan approval…
  r = await decide6(pa.jobId, rhea);
  check('§215: the passkey enrolled on the signer\'s page approves a plan, which is signed', r.status === 200 && r.body.status === 'SIGNED' && r.body.you?.credential === core.credentialSha256(rhea).slice(0, 16), JSON.stringify(r.body).slice(0, 300));
  // …and a 0.213 review attestation, verified again at admission.
  const HI6 = 'param([string]$Path)\nRemove-Item -LiteralPath $Path -Recurse -Force\n';
  const ANN6 = { userId: 'user_ann00006', name: 'Ann (author)' };
  const rq = { scriptId: 'scr_hi000006', versionId: 'ver_hi000006', name: 'Clean folder', version: 1, description: 'Deletes a folder', businessId: BIZ_A, businessName: 'Acme', risk: 'high', contentSha256: sr.sha256Hex(HI6), content: HI6, contributors: [ANN6], reviewer: { userId: rhea.userId, name: rhea.name } };
  const q = await in6('/internal/v1/script-reviews', { review: rq });
  const cq = await post6(`/attest/script/${q.body.id}/challenge`, { decision: 'approve' });
  const dq = await post6(`/attest/script/${q.body.id}/decide`, { challengeId: cq.body.challengeId, assertion: rhea.assert(cq.body.options, { origin: ORIGIN }) });
  check('§215: the same passkey attests a high-risk script review (0.213)', dq.status === 200 && dq.body.status === 'ATTESTED', JSON.stringify(dq.body));
  const a = (await j(`${IN6}/internal/v1/script-reviews/${q.body.id}`)).body?.attestation;
  const prop = {
    allowlistId: randomBytes(16).toString('hex'), scriptId: rq.scriptId, versionId: rq.versionId, name: rq.name, version: 1, description: rq.description, businessId: BIZ_A, businessName: 'Acme',
    language: 'powershell', targetOs: 'windows', risk: 'high', parameters: [{ name: 'Path', type: 'string', required: true, charset: 'safe_text', maxLength: 200 }],
    contentSha256: rq.contentSha256, content: HI6, contributors: [ANN6], reviewedBy: { userId: rhea.userId, name: rhea.name, at: new Date().toISOString() }, proposedBy: { userId: 'rem0te-auto-propose', name: 'Rem0te: proposed automatically' },
    reviewAttestation: a && { requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) },
  };
  r = await in6('/internal/v1/scripts', { proposal: prop });
  check('§215: the signer verifies that attestation against the enrolled key at admission, and adds the entry in direct mode', r.status === 201 && r.body.status === 'ACTIVE', JSON.stringify(r.body));

  // Expiry, lockout and cancellation.
  const exp = invite(['--minutes', '5']);
  skew6 = 6 * 60_000;
  r = await post6(`/enrol/${exp.id}/options`, { code: exp.code });
  check('§215: an expired invite is refused, even with the right code', r.status === 409 && r.body?.error === 'invite_not_open' && /expired/.test(r.body.message), JSON.stringify(r.body));
  skew6 = 0;
  {
    const c = await post6(`/enrol/${exp.id}/options`, { code: exp.code });
    skew6 = 6 * 60_000;
    const d = await post6(`/enrol/${exp.id}/register`, { code: exp.code, challengeId: c.body.challengeId, credential: syntheticPasskey({ userId: 'user_rhea0001', name: 'x' }).register(c.body.options, { origin: ORIGIN }) });
    skew6 = 0;
    check('§215: …and a registration made after it expires, with a prompt from before', c.status === 200 && d.status === 409 && d.body?.error === 'invite_not_open', JSON.stringify(d.body));
  }
  const lock = invite();
  for (let i = 0; i < 5; i++) await post6(`/enrol/${lock.id}/options`, { code: 'CCCCC-CCCCC-CCCCC-CCCCC' });
  r = await post6(`/enrol/${lock.id}/options`, { code: lock.code });
  check('§215: five wrong codes lock the invite for good; the right code then gets nothing', r.status === 409 && /locked/.test(r.body?.message ?? ''), JSON.stringify(r.body));
  const can = invite();
  o = cli6(['roster', 'cancel', '--invite', can.id, '--reason', 'sent to the wrong person']);
  r = await post6(`/enrol/${can.id}/options`, { code: can.code });
  check('§215: an invite the operator cancelled is refused', o.status === 0 && r.status === 409 && /cancelled/.test(r.body?.message ?? ''), JSON.stringify(r.body));
  // A passkey registered by someone else with an intercepted code: the operator cancels instead of confirming.
  const stolen = invite();
  const eve = syntheticPasskey({ userId: 'user_eve00001', name: 'Eve' });
  {
    const c = await post6(`/enrol/${stolen.id}/options`, { code: stolen.code });
    await post6(`/enrol/${stolen.id}/register`, { code: stolen.code, challengeId: c.body.challengeId, credential: eve.register(c.body.options, { origin: ORIGIN }) });
  }
  o = cli6(['roster', 'confirm', '--invite', stolen.id, '--confirm-fingerprint', core.fingerprint(rhea)]);
  check('§215: a passkey someone else created with an intercepted code fails the approver\'s read-back', o.status !== 0 && /someone else used its code/.test(o.stderr) && !rosterFile().includes(eve.credentialId), o.stderr);
  o = cli6(['roster', 'cancel', '--invite', stolen.id, '--reason', 'not created by Rhea']);
  check('§215: the operator cancels the stolen invite', o.status === 0, o.stderr);
  o = cli6(['roster', 'confirm', '--invite', stolen.id, '--confirm-fingerprint', core.fingerprint(eve)]);
  check('§215: once cancelled it can never be confirmed', o.status !== 0 && !rosterFile().includes(eve.credentialId), o.stderr);
  // Confirmation has a window.
  const late = invite();
  const lp = syntheticPasskey({ userId: 'user_rhea0001', name: 'Rhea' });
  {
    const c = await post6(`/enrol/${late.id}/options`, { code: late.code });
    await post6(`/enrol/${late.id}/register`, { code: late.code, challengeId: c.body.challengeId, credential: lp.register(c.body.options, { origin: ORIGIN }) });
    const f = join(d6, 'invites', `${late.id}.json`); const v = JSON.parse(readFileSync(f, 'utf8'));
    v.registration.at = new Date(Date.now() - 25 * 3_600_000).toISOString(); writeFileSync(f, JSON.stringify(v));
  }
  o = cli6(['roster', 'confirm', '--invite', late.id, '--confirm-fingerprint', core.fingerprint(lp)]);
  check('§215: a passkey not confirmed within a day is refused', o.status !== 0 && /more than 24 hours ago/.test(o.stderr), o.stderr);
  check('§215: no internal route reaches an invite', (await j(`${IN6}/enrol/${late.id}/options`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ code: late.code }) })).status === 404);

  // roster add: a portal export that names an RP ID this page cannot use is refused; the same RP ID is accepted.
  const portalPk = syntheticPasskey({ userId: 'user_port0001', name: 'Portal passkey' });
  const exportFor = (rpId) => JSON.stringify({ userId: portalPk.userId, name: portalPk.name, credentialId: portalPk.credentialId, publicKey: portalPk.publicKey, ...(rpId ? { rpId } : {}) });
  o = cli6(['roster', 'add', '--export', exportFor('remote.example.com'), '--approve', BIZ_A, '--confirm-fingerprint', core.fingerprint(portalPk)]);
  check('§215: roster add refuses a portal passkey whose RP ID (a sibling) cannot sign on the signer\'s page, naming both and the way out', o.status !== 0 && /created for the RP ID remote\.example\.com/.test(o.stderr) && /asks for 127\.0\.0\.1/.test(o.stderr) && /roster invite/.test(o.stderr) && !rosterFile().includes(portalPk.credentialId), o.stderr);
  o = cli6(['roster', 'add', '--export', exportFor('remote.example.com'), '--approve', BIZ_A, '--confirm-fingerprint', core.fingerprint(portalPk)], { APPROVAL_RP_ID: 'example.com' });
  check('§215: …checked against APPROVAL_RP_ID when the CLI is given it', o.status !== 0 && /asks for example\.com/.test(o.stderr), o.stderr);
  o = cli6(['roster', 'add', '--export', exportFor('127.0.0.1'), '--approve', BIZ_A, '--confirm-fingerprint', core.fingerprint(portalPk)]);
  check('§215: roster add accepts a portal passkey under the same RP ID (a shared parent domain), recording it', o.status === 0 && JSON.parse(rosterFile()).members.find((m) => m.credentialId === portalPk.credentialId)?.rpId === '127.0.0.1', o.stderr);
  const oldPk = syntheticPasskey({ userId: 'user_old00001', name: 'Old export' });
  o = cli6(['roster', 'add', '--export', oldPk.export(), '--approve', BIZ_A, '--confirm-fingerprint', core.fingerprint(oldPk)]);
  check('§215: an export from before 0.220 (no RP ID) is still added, with a warning saying what to check', o.status === 0 && /does not say which RP ID/.test(o.stderr), o.stderr);
  check('§215: core.rpIdProblem: equal RP IDs only (case aside)', core.rpIdProblem('Example.com', 'example.com') === null && core.rpIdProblem('remote.example.com', 'approve.example.com') !== null && core.rpIdProblem('example.com', 'approve.example.com') !== null);
  check('§215: the serving process never wrote the roster (only the CLI did)', !/saveRoster/.test(readFileSync(join(dist, 'approval-signer', 'server.js'), 'utf8')));
  await s6.close();
  rmSync(d6, { recursive: true, force: true });
}

// ── the boundary itself: the signer loads nothing of the portal's ─────────
const loaded = Object.keys(require.cache).filter((k) => /node_modules[\\/](@nestjs|@prisma|\.prisma)/.test(k));
check('the signer loads no Nest or Prisma module', loaded.length === 0, loaded.slice(0, 3).join(', '));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} approval-signer checks passed`);
