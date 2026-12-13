#!/usr/bin/env node
/**
 * Unit tests for contract ticket-rmm-v1 revision 3 (0.158, cs.revision3) —
 * no database, no network, so CI runs it after the build. The behavioural
 * suite against a running API and a loopback ClientSt0r is
 * scripts/e2e-integration-r3.mjs.
 *
 *   - the pure rules (revision3.ts): the capability list, the peer's
 *     diagnostic catalog, P9's header rule, diagnostic and fix state steps
 *     (approved only from APPROVED), result redaction and bounding, notes,
 *     the computer summary;
 *   - the schemas: strict, no field for a command, credential or path;
 *   - the revision 3 examples: current with this build (gen-r3-examples.mjs
 *     --check), every body valid against its schema, every signature and
 *     delegation token reproduced byte for byte with the TEST-ONLY keys,
 *     every event signature reproduced by rem0te's own signer, and every
 *     ClientSt0r → rem0te example accepted by rem0te's own request guard.
 *
 *   cd apps/api && npx nest build && node scripts/unit-integration-r3.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist', 'integration');
const src = (f) => readFileSync(path.join(here, '..', 'src', f), 'utf8');
const exRoot = path.join(here, '..', '..', '..', 'docs/contracts/ticket-rmm-v1/examples');
const keyFile = (k) => path.join(exRoot, 'keys', k);
const v2 = JSON.parse(readFileSync(path.join(exRoot, 'index.json'), 'utf8'));

const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-unit-r3-'));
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
const S = require(path.join(dist, 'signer.js'));
const { requestSweepEnabled } = require(path.join(dist, 'revision3-sweep.service.js'));
const { IntegrationAuthGuard } = require(path.join(dist, 'integration-auth.guard.js'));
const DC = require(path.join(dist, '..', 'diagnostics-catalog', 'catalog.js'));

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`  ✓ ${name}`); };

console.log('P1 — capabilities');
t('contract_revision is 3, and the four new delegation scopes exist', () => {
  assert.equal(K.CONTRACT_REVISION, 3);
  for (const s of ['diagnostics:read', 'computers:read', 'remote:launch', 'handoffs:create']) assert.ok(K.DELEGATION_SCOPES.includes(s), s);
});
t('remote_view is never listed; signed_actions only when actions can be proposed', () => {
  assert.deepEqual(R3.capabilityList({ proposable: true }), ['analysis.jobs', 'rmm_handoff', 'diagnostics_readonly', 'remote_control', 'signed_actions']);
  assert.deepEqual(R3.capabilityList({ proposable: false }), ['analysis.jobs', 'rmm_handoff', 'diagnostics_readonly', 'remote_control']);
  assert.ok(!/remote_view/.test(src('integration/revision3.ts').split('export function capabilityList')[1].split('\n}\n')[0].replace(/\/\/.*|\*.*$/gm, '').replace(/`remote_view`/g, '')));
});
t('the peer diagnostic catalog is exactly the read-only catalog keys without parameters, Windows only', () => {
  const want = DC.CATALOG.filter((e) => !e.params && e.risk === 'read_only').map((e) => e.key);
  assert.deepEqual(R3.peerDiagnostics().map((d) => d.key), want);
  assert.ok(!want.includes('dns_lookup') && !want.includes('tcp_port') && want.length >= 20);
  assert.ok(R3.peerDiagnostics().every((d) => d.device_classes.length === 1 && d.device_classes[0] === 'windows' && d.label && d.description));
  assert.ok(R3.isPeerDiagnostic('disk_space') && !R3.isPeerDiagnostic('tcp_port') && !R3.isPeerDiagnostic('rm -rf'));
});

console.log('\nP9 — the Idempotency-Key header');
t('absent or equal is fine; different, repeated or without a body key is refused', () => {
  assert.equal(R3.idempotencyHeaderProblem(undefined, 'k-12345678'), null);
  assert.equal(R3.idempotencyHeaderProblem('k-12345678', 'k-12345678'), null);
  assert.ok(R3.idempotencyHeaderProblem('k-other', 'k-12345678'));
  assert.ok(R3.idempotencyHeaderProblem(['k-12345678', 'k-12345678'], 'k-12345678'));
  assert.ok(R3.idempotencyHeaderProblem('k-12345678', undefined));
});
t('every revision 2 and 3 POST that carries idempotency_key checks the header', () => {
  const ctl = src('integration/integration.controller.ts');
  assert.ok(/idempotencyHeader\(req\);\n\s*const out = await this\.jobs\.submit\(/.test(ctl) && /idempotencyHeader\(req\);\n\s*const out = await this\.proposals\.propose\(/.test(ctl));
  const svc = src('integration/revision3.service.ts');
  assert.ok(/const headerProblem = idempotencyHeaderProblem\(idemHeader, body\.idempotency_key\);/.test(svc));
  assert.ok(svc.indexOf('idempotencyHeaderProblem(') < svc.indexOf('this.delegation.verifyToken(peer, token, SCOPE[kind]'));
});

console.log('\nP3 — diagnostic states');
t('a run\'s status in revision 3\'s words', () => {
  assert.deepEqual(['REQUESTED', 'DELIVERED', 'RUNNING', 'COMPLETED', 'FAILED', 'EXPIRED'].map(R3.diagnosticStateFor), ['accepted', 'running', 'running', 'completed', 'failed', 'failed']);
});
t('steps report every state passed through, in order, and final states are final', () => {
  assert.deepEqual(R3.diagnosticSteps('accepted', 'REQUESTED'), []);
  assert.deepEqual(R3.diagnosticSteps('accepted', 'DELIVERED'), ['running']);
  assert.deepEqual(R3.diagnosticSteps('accepted', 'COMPLETED'), ['running', 'completed']);
  assert.deepEqual(R3.diagnosticSteps('running', 'COMPLETED'), ['completed']);
  assert.deepEqual(R3.diagnosticSteps('running', 'RUNNING'), []);
  assert.deepEqual(R3.diagnosticSteps('accepted', 'EXPIRED'), ['running', 'failed']);
  for (const f of ['completed', 'failed', 'rejected']) assert.deepEqual(R3.diagnosticSteps(f, 'RUNNING'), []);
});
t('a result is redacted, keys outside the charset dropped, and cut to max_result_bytes, saying so', () => {
  const raw = { owner: 'tina@acme.example', ip: '203.0.113.5', 'bad key!': 'x', note: 'password=hunter2', items: Array.from({ length: 500 }, (_, i) => ({ i, name: `item ${i}` })) };
  const b = R3.boundResult(raw, 1024);
  const text = C.canonicalJson(b.result);
  assert.ok(b.truncated && b.bytes <= 1024 && Buffer.byteLength(text) === b.bytes);
  assert.ok(!/tina@|203\.0\.113\.5|hunter2|bad key/.test(text), text);
  const small = R3.boundResult({ a: 1, b: 'two' }, 1024);
  assert.equal(small.truncated, false); assert.deepEqual(small.result, { a: 1, b: 'two' });
  const huge = R3.boundResult({ s: 'word '.repeat(1000) }, 1024);
  assert.ok(huge.truncated && huge.bytes <= 1024);
  const scalar = R3.boundResult('plain', 1024);
  assert.deepEqual(scalar.result, { value: 'plain' });
});

console.log('\nP5 — fix states');
t('approved only from the plan\'s APPROVED or later; nothing while it awaits approval', () => {
  assert.deepEqual(R3.fixSteps('received', 'AWAITING_APPROVAL'), []);
  assert.deepEqual(R3.fixSteps('received', 'APPROVED'), ['approved']);
  assert.deepEqual(R3.fixSteps('received', 'DISPATCHED'), ['approved', 'running']);
  assert.deepEqual(R3.fixSteps('received', 'SUCCEEDED'), ['approved', 'running', 'succeeded']);
  assert.deepEqual(R3.fixSteps('approved', 'SUCCEEDED'), ['running', 'succeeded']);
  assert.deepEqual(R3.fixSteps('running', 'FAILED'), ['failed']);
  assert.deepEqual(R3.fixSteps('running', 'REFUSED_BY_ENDPOINT'), ['failed']);
  assert.deepEqual(R3.fixSteps('approved', 'NOT_EXECUTED'), ['running', 'failed']);
  assert.deepEqual(R3.fixSteps('received', 'SOMETHING_NEW'), []);
});
t('rejected, cancelled or expired before approval is rejected; after approval it is failed; finals are final', () => {
  for (const s of ['REJECTED', 'CANCELED', 'EXPIRED']) { assert.deepEqual(R3.fixSteps('received', s), ['rejected']); assert.deepEqual(R3.fixSteps('approved', s), ['failed']); }
  for (const f of ['succeeded', 'failed', 'rejected']) assert.deepEqual(R3.fixSteps(f, 'APPROVED'), []);
});
t('a failure carries a stable code, and only a plain reason', () => {
  assert.equal(R3.fixErrorFor('REJECTED', null).code, 'REJECTED');
  assert.ok(R3.fixErrorFor('FAILED', 'service_not_found').message.includes('(service_not_found)'));
  assert.ok(!R3.fixErrorFor('FAILED', '<script>alert(1)</script>').message.includes('<script>'));
  assert.equal(R3.fixErrorFor('SUCCEEDED', null), null);
});

console.log('\nP4/P7 — notes');
t('a note names the ticket, is redacted and bounded; a referral says nothing runs', () => {
  const h = R3.noteFor('handoff', '#42', ['Call tina@acme.example', 'at 198.51.100.7']);
  assert.ok(h.startsWith('ClientSt0r handoff — ticket #42') && !/tina@|198\.51/.test(h));
  assert.ok(/nothing runs/.test(R3.noteFor('referral', '#42', ['x'])));
  assert.ok(R3.noteFor('handoff', '#1', ['y'.repeat(20000)]).length <= R3.NOTE_MAX);
});

console.log('\nP6 — launch links');
t('ten minutes, a console path, no credential', () => {
  assert.equal(K.LAUNCH_TTL_S, 600);
  assert.equal(R3.launchExpiry(1_000_000).getTime(), 1_000_000 + 600_000);
  assert.equal(R3.launchUrl('https://rem0te.example/', 'abc123'), 'https://rem0te.example/integration-launch/abc123');
  const shape = Object.keys(K.RemoteLaunch.shape).join(',');
  assert.ok(!/password|rustdesk|token|secret|grant/i.test(shape), shape);
  assert.ok(K.RemoteLaunch.safeParse({ contract: 'ticket-rmm-v1', request_id: '7d1c5b8e-3f0a-4c2b-9e61-2a4f8d0c1b01', idempotency_key: 'k', rem0te_endpoint_id: 'e', ticket: { id: 't', ref: 'r' }, mode: 'view', launch_url: 'u', expires_at: new Date().toISOString() }).success === false);
});
t('the launch service only reads and writes its own user\'s row, and attach never refuses a connection', () => {
  const s = src('integration/launch.service.ts');
  assert.ok(/row\.actorUserId !== actor\.userId/.test(s) && /actorUserId: actor\.userId, endpointId, sessionId: null, openedAt: \{ not: null \}, expiresAt: \{ gt: now \}/.test(s));
  assert.ok(!/throw/.test(s.split('async attach(')[1]));
  assert.ok(/await this\.launches\.attach\(actor, integrationLaunch, id, info\.sessionId\)\.catch\(\(\) => undefined\);/.test(src('endpoints/endpoints.controller.ts')));
});

console.log('\nP10 — the computer summary');
t('online only inside the heartbeat window; every group carries its own observed_at', () => {
  const now = new Date(Date.UTC(2026, 11, 9, 12));
  const base = { organizationId: 'o', endpointId: 'e', platform: 'Windows', isOnline: true, lastSeenAt: new Date(now - 60_000), agentVersion: '0.155.0', signed: true, agentBound: true, inventory: null, alerts: null, patchSummary: null, now };
  const s = R3.computerSummary(base);
  assert.equal(s.connectivity.state, 'online'); assert.equal(s.agent.type, 'signed'); assert.equal(s.alerts, null);
  assert.equal(s.boot.last_boot_at, null); assert.equal(s.boot.observed_at, null);
  assert.equal(R3.computerSummary({ ...base, lastSeenAt: new Date(now - 3_600_000) }).connectivity.state, 'agent_silent');
  assert.equal(R3.computerSummary({ ...base, isOnline: false }).connectivity.state, 'offline');
  assert.equal(R3.computerSummary({ ...base, signed: false }).agent.type, 'standard');
  assert.equal(R3.computerSummary({ ...base, agentBound: false, agentVersion: null }).agent.type, 'none');
  const a = R3.computerSummary({ ...base, alerts: { critical: 1, warning: 2, info: 3 } });
  assert.equal(a.alerts.open, 6);
  assert.ok(K.ComputerSummary.safeParse(a).success);
});

console.log('\nschemas');
t('every request schema is strict and has no field for a command, script, path, URL to fetch, credential or RustDesk ID', () => {
  for (const name of ['DiagnosticRequest', 'FixRequest', 'RemoteLaunchRequest', 'HandoffRequest']) {
    const sch = K[name];
    const keys = JSON.stringify(Object.keys(sch.shape)) + JSON.stringify(Object.keys(sch.shape.fix?._def?.schema?.shape ?? sch.shape.fix?.shape ?? {}));
    assert.ok(!/command|script|path|url|password|credential|secret|rustdesk|token/i.test(keys), `${name}: ${keys}`);
    assert.equal(sch.safeParse({ ...{}, unexpected: 1 }).success, false);
  }
  const body = { contract: 'ticket-rmm-v1', request_id: '7d1c5b8e-3f0a-4c2b-9e61-2a4f8d0c1b01', idempotency_key: 'cs-r3-0001', organization_id: 'o', technician_id: 't', ticket: { id: 'T', ref: '#1' }, rem0te_endpoint_id: 'abc', diagnostic: 'disk_space' };
  assert.equal(K.DiagnosticRequest.parse(body).max_result_bytes, K.DEFAULT_RESULT_BYTES);
  assert.equal(K.DiagnosticRequest.safeParse({ ...body, command: 'whoami' }).success, false);
  assert.equal(K.DiagnosticRequest.safeParse({ ...body, max_result_bytes: 1 << 20 }).success, false);
});
t('the agreed schemas carry revision 3; the proposed ones stay proposed', () => {
  for (const f of ['diagnostic-request', 'diagnostic-event', 'fix-request', 'fix-event', 'remote-launch-request', 'remote-launch', 'handoff-request', 'handoff', 'computer-summary']) assert.ok(K.CONTRACT_SCHEMAS[f], f);
  assert.ok(!Object.keys(K.CONTRACT_SCHEMAS).some((k) => /timeline|security-snapshot|peer-capabilities/.test(k)));
});
t('the request sweep\'s off switch is exact', () => {
  assert.equal(requestSweepEnabled({ INTEGRATION_REQUEST_SWEEP: 'off' }), false);
  for (const v of [undefined, 'on', 'OFF', 'false', '0']) assert.equal(requestSweepEnabled({ INTEGRATION_REQUEST_SWEEP: v }), true, String(v));
});

console.log('\nrevision 3 examples, byte for byte, with the TEST-ONLY keys');
t('the examples on disk are what this build writes (gen-r3-examples.mjs --check)', () => {
  execFileSync(process.execPath, [path.join(here, 'gen-r3-examples.mjs'), '--check'], { stdio: 'pipe' });
});
{
  const dir = path.join(exRoot, 'revision-3');
  const index = JSON.parse(readFileSync(path.join(dir, 'index.json'), 'utf8'));
  const entries = index.examples.map((e) => ({ ...e, ex: JSON.parse(readFileSync(path.join(dir, e.file), 'utf8')) }));
  const selfKey = createPrivateKey(readFileSync(keyFile('rem0te-self.TEST-ONLY.pem'), 'utf8'));
  const reqKey = createPrivateKey(readFileSync(keyFile('clientst0r-request.TEST-ONLY.pem'), 'utf8'));
  const delKey = createPrivateKey(readFileSync(keyFile('clientst0r-delegation.TEST-ONLY.pem'), 'utf8'));
  const bodyText = (b) => (b == null ? '' : JSON.stringify(b));
  const REQ = { '/api/integration/v1/diagnostics/requests': K.DiagnosticRequest, '/api/integration/v1/fixes': K.FixRequest, '/api/integration/v1/remote/launch': K.RemoteLaunchRequest, '/api/integration/v1/handoffs': K.HandoffRequest };
  const RESP = { 'diagnostic-request': K.DiagnosticRequestView, 'fix-request.proposal': K.FixView, 'fix-request.referral': K.FixView, 'remote-launch': K.RemoteLaunch, handoff: K.Handoff, 'computer-summary': K.ComputerSummary, capabilities: K.Capabilities };
  t('index.json says revision 3 and names every file', () => {
    assert.equal(index.contract_revision, 3);
    assert.ok(entries.length >= 12);
  });
  for (const e of entries) {
    const r = e.ex.request;
    t(`${e.name}: bodies match their schemas`, () => {
      if (r.method === 'POST' && REQ[r.path]) assert.ok(REQ[r.path].safeParse(r.body).success, JSON.stringify(REQ[r.path].safeParse(r.body).error?.issues));
      if (RESP[e.name]) assert.ok(RESP[e.name].safeParse(e.ex.response.body).success, JSON.stringify(RESP[e.name].safeParse(e.ex.response.body).error?.issues?.slice(0, 3)));
      if (/^error\./.test(e.name)) assert.ok(K.ErrorBody.safeParse(e.ex.response.body).success);
      if (r.body?.event) assert.ok((r.body.event.diagnostic ? K.SignedDiagnosticEvent : K.SignedFixEvent).safeParse(r.body).success);
    });
    if (e.direction === 'rem0te_to_clientst0r') {
      t(`${e.name}: rem0te's signer reproduces the request and event signatures byte for byte`, () => {
        const h = r.headers;
        assert.equal(C.signEd25519(selfKey, C.requestSigningString({ audience: index.peer.peer_audience, method: r.method, pathWithQuery: r.path, timestamp: h['rem0te-timestamp'], nonce: h['rem0te-nonce'], bodySha256: C.sha256Hex(Buffer.from(bodyText(r.body))) })), h['rem0te-signature']);
        assert.deepEqual(S.signEvent(r.body.event), r.body.signature);
      });
    } else {
      t(`${e.name}: the TEST-ONLY ClientSt0r keys reproduce the request signature${r.headers['rem0te-delegation'] ? ' and the delegation token, bound to the body' : ''}`, () => {
        const h = r.headers;
        assert.equal(C.signEd25519(reqKey, C.requestSigningString({ audience: index.peer.audience, method: r.method, pathWithQuery: r.path, timestamp: h['rem0te-timestamp'], nonce: h['rem0te-nonce'], bodySha256: C.sha256Hex(Buffer.from(bodyText(r.body))) })), h['rem0te-signature']);
        if (h['rem0te-delegation']) {
          const jws = C.parseJws(h['rem0te-delegation']);
          assert.equal(C.signJws(delKey, jws.header.kid, jws.payload), h['rem0te-delegation']);
          if (r.body) assert.equal(jws.payload.req_sha256, C.sha256Hex(C.canonicalJson(REQ[r.path].parse(r.body))));
        }
      });
    }
  }
  const realNow = Date.now;
  const seen = new Set();
  const guard = new IntegrationAuthGuard({ consume: async (k) => (seen.has(k) ? false : (seen.add(k), true)) });
  let guarded = 0;
  for (const e of entries.filter((x) => x.direction === 'clientst0r_to_rem0te')) {
    const r = e.ex.request;
    const req = { method: r.method, originalUrl: r.path, headers: Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k.toLowerCase(), v])), rawBody: Buffer.from(bodyText(r.body)), socket: { remoteAddress: '203.0.113.9' } };
    Date.now = () => Number(r.headers['rem0te-timestamp']) * 1000 + 5_000;
    let out;
    try { out = await guard.canActivate({ switchToHttp: () => ({ getRequest: () => req }) }); } catch (err) { out = err; } finally { Date.now = realNow; }
    assert.equal(out, true, `${e.name}: ${out?.message ?? out}`);
    guarded++;
  }
  n++; console.log(`  ✓ rem0te's IntegrationAuthGuard accepts all ${guarded} ClientSt0r → rem0te revision 3 examples`);
}

console.log('\nwhat the service does, in order');
t('intake: schema, header, delegation bound to the body, actor, idempotency, live access, the integration pause, the computer, then the work', () => {
  const s = src('integration/revision3.service.ts');
  const intake = s.slice(s.indexOf('private async intake<'), s.indexOf('/** The row every kind starts from. */'));
  const order = ['schema.safeParse(raw)', 'idempotencyHeaderProblem(', 'this.delegation.verifyToken(peer, token, SCOPE[kind], payloadSha256)', 'claims.org !== body.organization_id', 'peerId_kind_idempotencyKey', 'this.delegation.requireActor(peer.id, claims).catch', "activePause(this.prisma, 'integration', who.customerId)", 'this.delegation.assertEndpoint(who.actor, body.rem0te_endpoint_id)', 'this.replay.consume('];
  let at = -1;
  for (const o of order) { const i = intake.indexOf(o, at + 1); assert.ok(i > at, `${o} out of order`); at = i; }
});
t('a diagnostic is DiagnosticsCatalogService.request as the technician; a fix is ActionsService.request labelled via clientst0r; a handoff is NotesService.create', () => {
  const s = src('integration/revision3.service.ts');
  assert.ok(/this\.diagnostics\.request\(who\.actor, body\.rem0te_endpoint_id, body\.diagnostic\)/.test(s));
  assert.ok(/this\.actions\.request\(\s*who\.actor, body\.rem0te_endpoint_id,/.test(s) && /via: 'clientst0r'/.test(s));
  assert.ok((s.match(/this\.notes\.create\(who\.actor,/g) ?? []).length === 2 && (s.match(/visibility: 'INTERNAL'/g) ?? []).length === 2);
  assert.ok(!/child_process|spawn|exec\(|fetch\(|safePost|signedPost/.test(s));
  assert.ok(!/meta: \{[^}]*(summary|details|reason: body|content)/.test(s));
});
t('the launch refuses view before anything is recorded, and checks the remote pause', () => {
  const s = src('integration/revision3.service.ts');
  const l = s.slice(s.indexOf('async requestLaunch('), s.indexOf('// ── P7'));
  assert.ok(l.indexOf("body.mode !== 'control'") < l.indexOf('createRow(') && l.indexOf("activePause(this.prisma, 'remote'") < l.indexOf('createRow('));
});
t('the worker holds request events under an integration pause without spending an attempt', () => {
  const w = src('integration/worker.service.ts');
  const d = w.slice(w.indexOf('private async deliverRequestEvents('));
  assert.ok(d.indexOf("activePause(this.prisma, 'integration', ev.customerId)") < d.indexOf('signedPost(') && /lastDeliveryError: 'held: integration paused'/.test(d) && !/deliveryAttempts: attempts[^}]*held/.test(d));
});

// 0.195 (audit phase 4): a revision 2 peer keeps working against revision 3.
// Revisions only add: every field the revision 2 capabilities example carries
// is still there at revision 3 with the same JSON type, and the only new
// top-level fields are the documented optional additions (P1). A peer pinned
// to revision 2 reads `contract_revision >= 2`, not `== 2`.
{
  const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
  const capsOf = (f) => JSON.parse(readFileSync(path.join(exRoot, f), 'utf8')).response.body;
  const r2 = capsOf('capabilities.json'), r3 = capsOf('revision-3/capabilities.json');
  const sameShape = (a, b, at, out) => {
    for (const [k, v] of Object.entries(a)) {
      if (!(k in b)) { out.push(`${at}${k} missing`); continue; }
      if (typeOf(v) !== typeOf(b[k])) { out.push(`${at}${k}: ${typeOf(v)} → ${typeOf(b[k])}`); continue; }
      if (typeOf(v) === 'object') sameShape(v, b[k], `${at}${k}.`, out);
      if (typeOf(v) === 'array' && typeOf(v[0]) === 'object' && typeOf(b[k][0]) === 'object') sameShape(v[0], b[k][0], `${at}${k}[].`, out);
    }
    return out;
  };
  t('revision 2 compatibility: every revision 2 capabilities field is still there, with the same type', () => {
    assert.equal(r2.contract_revision, 2); assert.equal(r3.contract_revision, 3);
    assert.deepEqual(sameShape(r2, r3, '', []), []);
  });
  t('revision 2 compatibility: revision 3 adds only the optional P1 fields at the top level', () => {
    const added = Object.keys(r3).filter((k) => !(k in r2));
    assert.deepEqual(added.sort(), ['capabilities', 'diagnostics']);
    const shape = K.Capabilities.shape;
    for (const k of added) assert.ok(shape[k].isOptional(), `${k} is optional in the runtime schema`);
  });
  t('revision 2 compatibility: the server advertises the current revision, and both example sets say which one they are', () => {
    assert.equal(K.CONTRACT_REVISION, 3);
    assert.equal(v2.contract_revision, 2);
    assert.equal(JSON.parse(readFileSync(path.join(exRoot, 'revision-3', 'index.json'), 'utf8')).contract_revision, 3);
    assert.ok(/contract_revision: CONTRACT_REVISION,/.test(src('integration/integration.controller.ts')));
  });
}

rmSync(tmp, { recursive: true, force: true });
console.log(`\n${n} passed`);
