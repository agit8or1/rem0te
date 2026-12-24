#!/usr/bin/env node
/**
 * Contract ticket-rmm-v1 revision 3 examples (0.158, cs.revision3), written
 * to docs/contracts/ticket-rmm-v1/examples/revision-3/ with the TEST-ONLY
 * keys in examples/keys. Deterministic: fixed times, nonces and ids, and
 * Ed25519 signatures are deterministic, so the same build writes the same
 * bytes. `--check` fails when the files on disk differ from what this build
 * writes (CI runs it through unit-integration-r3.mjs).
 *
 * Bodies come from rem0te's own pure builders (revision3.ts: views, events,
 * the capability list and the diagnostic catalog, the computer summary);
 * events are signed by rem0te's own signer.signEvent. The keys protect
 * nothing and must never be configured on a server.
 *
 *   cd apps/api && npx nest build && node scripts/gen-r3-examples.mjs [--check]
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist', 'integration');
const exRoot = path.join(here, '..', '..', '..', 'docs/contracts/ticket-rmm-v1/examples');
const outDir = path.join(exRoot, 'revision-3');
const keyFile = (k) => path.join(exRoot, 'keys', k);
const v2 = JSON.parse(readFileSync(path.join(exRoot, 'index.json'), 'utf8'));
// The examples are byte-for-byte fixtures of revision 3 as it was agreed in
// 0.158.0, so the version they carry is fixed: a later release bumping
// version.json must not make them out of date.
const VERSION = '0.158.0';

const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-r3-examples-'));
writeFileSync(path.join(tmp, 'peers.json'), JSON.stringify({
  self: { keyId: v2.rem0te.key_id.split('/')[1], privateKeyFile: keyFile('rem0te-self.TEST-ONLY.pem') },
  peers: [{
    id: v2.peer.id, audience: v2.peer.audience, peerAudience: v2.peer.peer_audience,
    requestKeys: [{ kid: v2.peer.request_key_id.split('/')[1], publicKeyPem: readFileSync(keyFile('clientst0r-request.pub.pem'), 'utf8') }],
    delegationKeys: [{ kid: v2.peer.delegation_key_id, publicKeyPem: readFileSync(keyFile('clientst0r-delegation.pub.pem'), 'utf8') }],
    inferenceUrl: 'https://clientst0r.example/api/integration/v1/inference', eventsUrl: 'https://clientst0r.example/api/integration/v1/events',
    modelProfiles: ['triage-fast'],
  }],
}));
process.env.INTEGRATION_PEERS_FILE = path.join(tmp, 'peers.json');
const C = require(path.join(dist, 'crypto.js'));
const K = require(path.join(dist, 'contract.js'));
const R3 = require(path.join(dist, 'revision3.js'));
// 0.280 (§287): the advertised actions are rem0te's own rule (peerProposable), not a hand-written list:
// the list written here before 0.280 named five, four of which a proposal could never use.
const CAT = require(path.join(dist, '..', 'actions', 'catalog.js'));
const S = require(path.join(dist, 'signer.js'));

const selfKey = createPrivateKey(readFileSync(keyFile('rem0te-self.TEST-ONLY.pem'), 'utf8'));
const reqKey = createPrivateKey(readFileSync(keyFile('clientst0r-request.TEST-ONLY.pem'), 'utf8'));
const delKey = createPrivateKey(readFileSync(keyFile('clientst0r-delegation.TEST-ONLY.pem'), 'utf8'));

// Fixed moment and ids: 2026-12-09T12:00:00Z.
const T = Date.UTC(2026, 11, 9, 12) / 1000;
const iso = (s) => new Date(s * 1000).toISOString();
const ORG = 'org-acme-r3', TECH = 'cs-tina', EP = 'cmr3example0000endpoint01';
const TICKET = { id: 'T-r3-42', ref: '#42', revision: 3 };
let nonceN = 0;
const nonce = () => `r3-example-nonce-${String(++nonceN).padStart(4, '0')}`;
const jti = (n) => `r3examplejti${String(n).padStart(20, '0')}`;
const bodyText = (b) => (b == null ? '' : JSON.stringify(b));

function fromPeer({ method, p, body, scope, ts, idem, schema, n }) {
  const t = String(ts);
  const nn = nonce();
  const sig = C.signEd25519(reqKey, C.requestSigningString({ audience: v2.peer.audience, method, pathWithQuery: p, timestamp: t, nonce: nn, bodySha256: C.sha256Hex(Buffer.from(bodyText(body))) }));
  const headers = { 'content-type': 'application/json', 'rem0te-key-id': v2.peer.request_key_id, 'rem0te-timestamp': t, 'rem0te-nonce': nn, 'rem0te-signature': sig };
  if (idem !== undefined) headers['idempotency-key'] = idem;
  if (scope) {
    const parsed = schema ? schema.parse(body) : null;
    headers['rem0te-delegation'] = C.signJws(delKey, v2.peer.delegation_key_id, {
      iss: v2.peer.id, aud: v2.peer.audience, sub: TECH, org: ORG, scope, iat: ts, exp: ts + 120, jti: jti(n),
      ...(parsed ? { req_sha256: C.sha256Hex(C.canonicalJson(parsed)) } : {}),
    });
  }
  return { method, path: p, headers, ...(body ? { body } : {}) };
}
function toPeer({ event, ts }) {
  const signed = { event, signature: S.signEvent(event) };
  const t = String(ts), nn = nonce();
  const p = '/api/integration/v1/events';
  const sig = C.signEd25519(selfKey, C.requestSigningString({ audience: v2.peer.peer_audience, method: 'POST', pathWithQuery: p, timestamp: t, nonce: nn, bodySha256: C.sha256Hex(Buffer.from(JSON.stringify(signed))) }));
  return { method: 'POST', path: p, headers: { 'content-type': 'application/json', 'rem0te-key-id': v2.rem0te.key_id, 'rem0te-timestamp': t, 'rem0te-nonce': nn, 'rem0te-signature': sig }, body: signed };
}
const json = { 'content-type': 'application/json; charset=utf-8' };

// Synthetic request rows, as the service stores them.
const row = (over) => ({
  peerId: v2.peer.id, idempotencyKey: 'cs-r3-0001', externalOrgId: ORG, externalTechnicianId: TECH, endpointId: EP,
  ticketId: TICKET.id, ticketRef: TICKET.ref, ticketRevision: TICKET.revision, diagnosticKey: null, result: null, resultBytes: null, truncated: false,
  fixKind: null, actionId: null, actionVersion: null, statedRisk: null, actionJobId: null, verification: null, noteId: null, launchMode: null, expiresAt: null,
  errorCode: null, errorMessage: null, createdAt: new Date(T * 1000), updatedAt: new Date(T * 1000), completedAt: null, lastEventSequence: 1, ...over,
});

const ex = [];
const add = (name, direction, description, request, response) => ex.push({ name, direction, description, request, response });

// P1
{
  const pubPem = readFileSync(keyFile('rem0te-self.pub.pem'), 'utf8');
  const body = {
    contract: K.CONTRACT, contract_revision: K.CONTRACT_REVISION, rem0te_version: VERSION, audience: v2.peer.audience, peer_id: v2.peer.id,
    organizations: [{ organization_id: ORG, business_id: 'cmr3examplebusiness00001', business_name: 'Acme Dental', paused: [] }],
    features: { ticket_analysis: true, model_comparison: true, endpoint_evidence: ['inventory', 'heartbeat'], actions: CAT.peerProposableIds(), alerts: true },
    capabilities: R3.capabilityList({ proposable: true }),
    diagnostics: R3.peerDiagnostics(),
    model_profiles: ['triage-fast'],
    limits: { max_model_profiles: 3, max_job_ttl_seconds: K.MAX_JOB_TTL_S, max_delegation_ttl_seconds: K.MAX_DELEGATION_TTL_S, max_request_bytes: K.MAX_REQUEST_BYTES },
    signing_keys: [{ kid: v2.rem0te.key_id, alg: 'Ed25519', public_key_pem: pubPem }],
  };
  add('capabilities', 'clientst0r_to_rem0te', 'P1: discovery. `capabilities` lists what this rem0te offers (never `remote_view`: view-only is not enforced on the launch path), and `diagnostics` the read-only catalog keys a peer may request, all Windows, none taking parameters.',
    fromPeer({ method: 'GET', p: '/api/integration/v1/capabilities', ts: T }), { status: 200, headers: json, body });
}
// P2/P3
const dReq = { contract: K.CONTRACT, request_id: '7d1c5b8e-3f0a-4c2b-9e61-2a4f8d0c1b01', idempotency_key: 'cs-r3-diag-0001', organization_id: ORG, technician_id: TECH, ticket: TICKET, rem0te_endpoint_id: EP, diagnostic: 'disk_space', max_result_bytes: 4096 };
const dRow = row({ kind: 'diagnostic', requestId: dReq.request_id, idempotencyKey: dReq.idempotency_key, state: 'accepted', diagnosticKey: 'disk_space' });
add('diagnostic-request', 'clientst0r_to_rem0te', 'P2: a read-only catalog diagnostic, requested for the mapped technician (delegation scope diagnostics:read, bound to the body). P9: the Idempotency-Key header equals the body key. 202: an ordinary catalog run, as the console would ask for it.',
  fromPeer({ method: 'POST', p: '/api/integration/v1/diagnostics/requests', body: dReq, scope: 'diagnostics:read', ts: T + 1, idem: dReq.idempotency_key, schema: K.DiagnosticRequest, n: 1 }),
  { status: 202, headers: json, body: R3.toDiagnosticView(dRow) });
{
  const b = R3.boundResult({ drives: [{ letter: 'C:', sizeGb: 476, freeGb: 21.4, label: 'OS' }, { letter: 'D:', sizeGb: 931, freeGb: 610.2, label: 'Data' }], owner: 'tina@acme-dental.example' }, 4096);
  const done = row({ ...dRow, state: 'completed', result: b.result, resultBytes: b.bytes, truncated: b.truncated, updatedAt: new Date((T + 95) * 1000), completedAt: new Date((T + 95) * 1000), lastEventSequence: 3 });
  const event = R3.requestEvent(done, 'diagnostic.completed', null, { eventId: '7d1c5b8e-3f0a-4c2b-9e61-2a4f8d0c1e03', occurredAt: new Date((T + 95) * 1000) });
  add('event.diagnostic-completed', 'rem0te_to_clientst0r', 'P3: the third event of the request (accepted, running, completed), signed rem0te-event-v1. `result` is device output: every string redacted by rem0te (the e-mail address here), cut to max_result_bytes, `truncated` saying whether anything was cut.',
    toPeer({ event, ts: T + 96 }), { status: 204, headers: {}, body: null });
}
// P4/P5
const fixP = { contract: K.CONTRACT, request_id: '9a3e2f10-6b7c-4d8e-a1f2-3b4c5d6e7f01', idempotency_key: 'cs-r3-fix-0001', organization_id: ORG, technician_id: TECH, ticket: TICKET, rem0te_endpoint_id: EP,
  fix: { summary: 'Start the Print Spooler on the front desk PC.', risk: 'low', action: { id: 'windows.service.start', version: 1 }, params: { service: 'Spooler' } }, reason: 'Nothing prints; the spooler is stopped.', origin: 'ai_suggestion' };
const plan = { id: '4f6e8d2c-1a3b-4c5d-8e9f-0a1b2c3d4e01', risk: 'low', approvalUrl: 'https://signer.example/approve/4f6e8d2c-1a3b-4c5d-8e9f-0a1b2c3d4e01', digest: 'a'.repeat(64), approvalsRequired: 2 };
const fRow = row({ kind: 'fix', requestId: fixP.request_id, idempotencyKey: fixP.idempotency_key, state: 'received', fixKind: 'proposal', statedRisk: 'low', actionId: 'windows.service.start', actionVersion: 1, actionJobId: plan.id });
add('fix-request.proposal', 'clientst0r_to_rem0te', 'P4: a fix naming a catalog action (delegation scope actions:propose, bound to the body). It becomes an ordinary plan awaiting approval on rem0te\'s approval signer, through the portal\'s own Request path; nothing runs because a peer asked.',
  fromPeer({ method: 'POST', p: '/api/integration/v1/fixes', body: fixP, scope: 'actions:propose', ts: T + 2, schema: K.FixRequest, n: 2 }),
  { status: 201, headers: json, body: R3.toFixView(fRow, plan) });
{
  const approved = row({ ...fRow, state: 'approved', updatedAt: new Date((T + 600) * 1000), lastEventSequence: 2 });
  const event = R3.requestEvent(approved, 'fix.approved', plan, { eventId: '9a3e2f10-6b7c-4d8e-a1f2-3b4c5d6e7e02', occurredAt: new Date((T + 600) * 1000) });
  add('event.fix-approved', 'rem0te_to_clientst0r', 'P5: fix.approved, sent only after the plan is approved by passkeys on the approval signer\'s roster.',
    toPeer({ event, ts: T + 601 }), { status: 204, headers: {}, body: null });
  const ok = row({ ...fRow, state: 'succeeded', verification: { outcome: 'succeeded', observed: { service: 'Spooler', state: 'running' }, reported_at: iso(T + 900) }, updatedAt: new Date((T + 905) * 1000), completedAt: new Date((T + 905) * 1000), lastEventSequence: 4 });
  const ev2 = R3.requestEvent(ok, 'fix.succeeded', plan, { eventId: '9a3e2f10-6b7c-4d8e-a1f2-3b4c5d6e7e04', occurredAt: new Date((T + 905) * 1000) });
  add('event.fix-succeeded', 'rem0te_to_clientst0r', 'P5: fix.succeeded with the computer\'s verification, verbatim. ClientSt0r treats it as "verifying" until monitoring confirms recovery.',
    toPeer({ event: ev2, ts: T + 906 }), { status: 204, headers: {}, body: null });
}
{
  const ref = { ...fixP, request_id: '9a3e2f10-6b7c-4d8e-a1f2-3b4c5d6e7f02', idempotency_key: 'cs-r3-fix-0002', fix: { summary: 'Reinstall the printer driver from the vendor package.', risk: 'high', action: null, params: {} }, origin: 'technician' };
  const rr = row({ kind: 'fix', requestId: ref.request_id, idempotencyKey: ref.idempotency_key, state: 'received', fixKind: 'referral', statedRisk: 'high', noteId: 'cmr3examplenote000000001' });
  add('fix-request.referral', 'clientst0r_to_rem0te', 'P4: no catalog action fits, so it is a staff note for a technician (fix.received only). Free text never becomes a command.',
    fromPeer({ method: 'POST', p: '/api/integration/v1/fixes', body: ref, scope: 'actions:propose', ts: T + 3, schema: K.FixRequest, n: 3 }),
    { status: 201, headers: json, body: R3.toFixView(rr, null) });
}
// P6
{
  const l = { contract: K.CONTRACT, request_id: 'c2d4e6f8-0a1b-4c3d-9e5f-7a8b9c0d1e01', idempotency_key: 'cs-r3-launch-0001', organization_id: ORG, technician_id: TECH, ticket: { id: TICKET.id, ref: TICKET.ref }, rem0te_endpoint_id: EP, mode: 'control' };
  const lr = row({ kind: 'launch', requestId: l.request_id, idempotencyKey: l.idempotency_key, ticketRevision: null, state: 'issued', launchMode: 'control', expiresAt: R3.launchExpiry((T + 4) * 1000), createdAt: new Date((T + 4) * 1000) });
  add('remote-launch', 'clientst0r_to_rem0te', 'P6: a link to rem0te\'s own device page (delegation scope remote:launch). No credential, RustDesk ID or password. It works only for the mapped technician signed in to rem0te, for ten minutes; Connect there is the ordinary Connect.',
    fromPeer({ method: 'POST', p: '/api/integration/v1/remote/launch', body: l, scope: 'remote:launch', ts: T + 4, schema: K.RemoteLaunchRequest, n: 4 }),
    { status: 201, headers: json, body: R3.toRemoteLaunch(lr, 'cmr3examplelaunch0000001', 'https://rem0te.example') });
  const v = { ...l, request_id: 'c2d4e6f8-0a1b-4c3d-9e5f-7a8b9c0d1e02', idempotency_key: 'cs-r3-launch-0002', mode: 'view' };
  add('error.remote-launch-view-only', 'clientst0r_to_rem0te', 'P6: mode view is refused until view-only is enforced on the computer.',
    fromPeer({ method: 'POST', p: '/api/integration/v1/remote/launch', body: v, scope: 'remote:launch', ts: T + 5, schema: K.RemoteLaunchRequest, n: 5 }),
    { status: 400, headers: json, body: { error: { code: 'VIEW_ONLY_NOT_ENFORCEABLE', message: 'View-only is not enforced on this computer, so a view-only link is not issued.' } } });
}
// P7
{
  const h = { contract: K.CONTRACT, request_id: 'e1f2a3b4-c5d6-4e7f-8a9b-0c1d2e3f4a01', idempotency_key: 'cs-r3-handoff-0001', organization_id: ORG, technician_id: TECH, ticket: TICKET, rem0te_endpoint_id: EP, context: { summary: 'Printer outage at the front desk; spooler restarted twice, still failing.', details: 'Escalating to on-site.' } };
  const hr = row({ kind: 'handoff', requestId: h.request_id, idempotencyKey: h.idempotency_key, state: 'recorded', noteId: 'cmr3examplenote000000002', createdAt: new Date((T + 6) * 1000) });
  add('handoff', 'clientst0r_to_rem0te', 'P7: a staff note in the computer\'s History with the ticket reference, after rem0te\'s own redaction (delegation scope handoffs:create), and nothing else.',
    fromPeer({ method: 'POST', p: '/api/integration/v1/handoffs', body: h, scope: 'handoffs:create', ts: T + 6, schema: K.HandoffRequest, n: 6 }),
    { status: 201, headers: json, body: R3.toHandoff(hr) });
}
// P9
{
  const b = { ...dReq, request_id: '7d1c5b8e-3f0a-4c2b-9e61-2a4f8d0c1b02', idempotency_key: 'cs-r3-diag-0002' };
  add('error.idempotency-key-mismatch', 'clientst0r_to_rem0te', 'P9: an Idempotency-Key header must equal the body\'s idempotency_key; a different one is 400 and nothing is recorded.',
    fromPeer({ method: 'POST', p: '/api/integration/v1/diagnostics/requests', body: b, scope: 'diagnostics:read', ts: T + 7, idem: 'cs-r3-diag-9999', schema: K.DiagnosticRequest, n: 7 }),
    { status: 400, headers: json, body: { error: { code: 'IDEMPOTENCY_KEY_MISMATCH', message: 'Idempotency-Key does not equal the body\'s idempotency_key' } } });
}
// P10
{
  const body = R3.computerSummary({
    organizationId: ORG, endpointId: EP, platform: 'Windows', isOnline: true, lastSeenAt: new Date((T - 120) * 1000), agentVersion: '0.155.0', signed: true, agentBound: true,
    inventory: { lastBootAt: new Date((T - 86_400) * 1000), collectedAt: new Date((T - 3600) * 1000) }, alerts: { critical: 1, warning: 2, info: 0 },
    patchSummary: { evidence_source: 'signed_agent_scan', evidence_at: iso(T - 7200), evidence_age_hours: 2, freshness: 'fresh', last_boot_at: iso(T - 86_400), managed_by: 'rem0te_or_windows_update', managers: [], reboot_required: false, pending_count: 1, pending_kbs: ['KB5047621'], confirmed_kbs: ['KB5046613'], failed_kbs: [], awaiting_confirmation_kbs: [], deploy_available: true },
    now: new Date(T * 1000),
  });
  add('computer-summary', 'clientst0r_to_rem0te', 'P10: a computer\'s health for a ticket (delegation scope computers:read). Every group says when it was observed; `alerts` is null for a technician without monitoring:alerts.',
    fromPeer({ method: 'GET', p: `/api/integration/v1/computers/${EP}/summary?organization_id=${ORG}`, scope: 'computers:read', ts: T + 8, n: 8 }),
    { status: 200, headers: json, body });
}

const index = {
  contract: K.CONTRACT, contract_revision: 3, generated_by: 'apps/api/scripts/gen-r3-examples.mjs', rem0te_version: VERSION,
  peer: v2.peer, rem0te: v2.rem0te,
  keys: '../keys/*.pub.pem verify these examples; ../keys/*.TEST-ONLY.pem are their private halves, published on purpose so the signatures can be reproduced. They protect nothing and must never be configured on a server.',
  examples: ex.map((e) => ({ name: e.name, file: `${e.name}.json`, direction: e.direction, description: e.description })),
};
const files = new Map([['index.json', index], ...ex.map((e) => [`${e.name}.json`, { name: e.name, description: e.description, direction: e.direction, request: e.request, response: e.response }])]);
const text = (v) => `${JSON.stringify(v, null, 2)}\n`;
rmSync(tmp, { recursive: true, force: true });

if (process.argv.includes('--check')) {
  const bad = [];
  for (const [f, v] of files) if (!existsSync(path.join(outDir, f)) || readFileSync(path.join(outDir, f), 'utf8') !== text(v)) bad.push(f);
  if (existsSync(outDir)) for (const f of readdirSync(outDir)) if (!files.has(f)) bad.push(`${f} (not written by this build)`);
  if (bad.length) { console.error(`revision 3 examples are out of date: ${bad.join(', ')}\nrun: node apps/api/scripts/gen-r3-examples.mjs`); process.exit(1); }
  console.log(`revision 3 examples: ${files.size} files current`);
} else {
  mkdirSync(outDir, { recursive: true });
  for (const f of readdirSync(outDir)) if (!files.has(f)) rmSync(path.join(outDir, f));
  for (const [f, v] of files) writeFileSync(path.join(outDir, f), text(v));
  console.log(`wrote ${files.size} files to ${path.relative(process.cwd(), outDir)}`);
}
