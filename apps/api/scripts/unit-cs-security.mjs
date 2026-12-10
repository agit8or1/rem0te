#!/usr/bin/env node
/**
 * Unit tests for 0.154 (§146): a device's security summary for ClientSt0r
 * (cs.security, PROPOSED P17, not agreed by ClientSt0r) and "Open in the PSA"
 * ticket links (ux.p1-12). No database, no network: CI runs it after the
 * build. The behavioural suite is e2e-cs-security-share.mjs.
 *
 *   cd apps/api && npx nest build && node scripts/unit-cs-security.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import path from 'node:path';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..', '..', '..');
const dist = path.join(here, '..', 'dist');
const K = require(path.join(dist, 'integration', 'contract.js'));
const C = require(path.join(dist, 'integration', 'crypto.js'));
const B = require(path.join(dist, 'integration', 'security-share.js'));
const CT = require(path.join(dist, 'security-center', 'controls.js'));
const SC = require(path.join(dist, 'security-center', 'scores.js'));
const RU = require(path.join(dist, 'security-center', 'rollups.js'));
const L = require(path.join(dist, 'psa', 'ticket-link.js'));
const src = (p) => readFileSync(path.join(root, p), 'utf8');

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`  ✓ ${name}`); };

console.log('the proposed contract (P17) agrees with the Center');
t('closed lists are the Center\'s own, in order', () => {
  assert.deepEqual([...K.SNAPSHOT_STATUSES], [...CT.CONTROL_STATUSES]);
  assert.deepEqual([...K.SNAPSHOT_SEVERITIES], [...CT.SEVERITIES]);
  assert.deepEqual([...K.SNAPSHOT_CATEGORIES], [...CT.CATEGORIES]);
  assert.deepEqual([...K.SNAPSHOT_BANDS], [...SC.BANDS]);
  assert.deepEqual([...K.SNAPSHOT_CONFIDENCES], [...SC.CONFIDENCES]);
  for (const s of ['scored', 'not_enough_evidence', 'no_snapshot', 'not_applicable']) assert.ok(K.SNAPSHOT_SCORE_STATES.includes(s));
});
t('the snapshot is proposed, never agreed: in no contract revision (revision 3 from 0.158 does not include it)', () => {
  assert.ok(K.PROPOSED_SCHEMAS['security-snapshot-event'] && K.PROPOSED_SCHEMAS['security-snapshot-response']);
  assert.ok(!('security-snapshot-event' in K.CONTRACT_SCHEMAS));
  assert.equal(K.CONTRACT_REVISION, 3);
  assert.equal(K.SECURITY_SNAPSHOT_FEATURE, 'security_findings_v1');
});

const now = Date.UTC(2026, 11, 9, 12);
const DAY = 86_400_000;
const win = CT.CONTROLS.filter((c) => c.platform === 'windows');
const [c1, c2, c3, c4] = win;
const daily = {
  day: new Date(SC.utcDay(now)), postureScore: 82, postureCoverage: 0.9, postureConfidence: 'high',
  healthScore: null, healthCoverage: 0.3, healthConfidence: 'low', computedAt: new Date(now - 3_600_000),
};
const findings = [
  { controlId: c1.id, status: 'pass', checkedAt: new Date(now - 3_600_000), held: false },
  { controlId: c2.id, status: 'fail', checkedAt: new Date(now - 3_600_000), held: true },
  { controlId: c3.id, status: 'pass', checkedAt: new Date(now - 30 * DAY), held: false },
  { controlId: c4.id, status: 'fail', checkedAt: new Date(now - 30 * DAY), held: true },
  { controlId: 'windows.not-a-control', status: 'pass', checkedAt: new Date(now), held: false },
];
const body = B.buildSecuritySnapshot({ id: 'cmabc123', platform: 'Windows 11 Pro' }, findings, daily, now);

console.log('\nwhat the snapshot carries');
t('stale is unknown, never pass; an exception holds only on a current failure and is never passing', () => {
  const f = Object.fromEntries(body.findings.map((x) => [x.control_id, x]));
  assert.equal(f[c1.id].status, 'pass'); assert.equal(f[c1.id].passing, true);
  assert.equal(f[c2.id].status, 'fail'); assert.equal(f[c2.id].excepted, true); assert.equal(f[c2.id].passing, false);
  assert.equal(f[c3.id].status, 'unknown'); assert.equal(f[c3.id].stale, true); assert.equal(f[c3.id].passing, false);
  assert.equal(f[c4.id].status, 'unknown'); assert.equal(f[c4.id].excepted, false);
  assert.equal(f['windows.not-a-control'], undefined);
  assert.deepEqual(body.counts, { pass: 1, fail: 1, unknown: 3, not_applicable: 0, stale: 2, excepted: 1, total: 5 });
});
t('a score is a number only where the Center shows one; below 50% coverage it is not', () => {
  assert.deepEqual(body.posture, { state: 'scored', score: 82, band: 'good', coverage_percent: 90, confidence: 'high' });
  assert.equal(body.health.state, 'not_enough_evidence'); assert.equal(body.health.score, null); assert.equal(body.health.band, null);
  const old = B.buildSecuritySnapshot({ id: 'cmabc123', platform: 'Windows' }, [], { ...daily, day: new Date(SC.utcDay(now) - 5 * DAY) }, now);
  assert.equal(old.posture.state, 'no_snapshot'); assert.equal(old.posture.score, null); assert.equal(old.snapshot_day, null);
  const none = B.buildSecuritySnapshot({ id: 'cmabc123', platform: 'FreeBSD' }, [], daily, now);
  assert.equal(none.posture.state, 'not_applicable'); assert.equal(none.device.platform, 'other');
  assert.equal(RU.LATEST_WITHIN_DAYS, 2);
});
t('ids and closed values only: no evidence, basis, fingerprint, reason, name or host anywhere', () => {
  const ev = K.SecuritySnapshotEvent.parse({ contract: K.CONTRACT, event_id: randomUUID(), type: 'security.snapshot', occurred_at: new Date(now).toISOString(), peer_id: 'cs-1', organization_id: 'org-1', ...body });
  const keys = new Set();
  const walk = (v) => { if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { keys.add(k); walk(x); } };
  walk(ev);
  for (const k of ['evidence', 'basis', 'fingerprint', 'reason', 'hostname', 'name', 'customer', 'site', 'managedBy', 'authority', 'grantedBy', 'os']) assert.ok(!keys.has(k), k);
  assert.ok(!JSON.stringify(ev).includes('Windows 11 Pro'));
  assert.throws(() => K.SecuritySnapshotEvent.parse({ ...ev, device: { ...ev.device, hostname: 'PC-1' } }));
  assert.throws(() => K.SecuritySnapshotEvent.parse({ ...ev, findings: [{ ...ev.findings[0], evidence: 'x' }] }));
  assert.throws(() => K.SecuritySnapshotEvent.parse({ ...ev, device: { ...ev.device, rem0te_endpoint_id: 'PC 1' } }));
  assert.throws(() => K.SecuritySnapshotEvent.parse({ ...ev, findings: [{ ...ev.findings[0], status: 'excepted' }] }));
});
t('at most 200 findings, the rest counted and `truncated` said', () => {
  const many = Array.from({ length: 260 }, (_, i) => ({ controlId: win[i % win.length].id, status: 'pass', checkedAt: new Date(now), held: false }));
  const b = B.buildSecuritySnapshot({ id: 'cmabc123', platform: 'Windows' }, many, null, now);
  assert.equal(b.findings.length, K.SNAPSHOT_MAX_FINDINGS); assert.equal(b.counts.total, 260); assert.equal(b.truncated, true);
  assert.equal(body.truncated, false);
});

console.log('\nsigning');
t('the snapshot signs under its own prefix, so it can never be replayed as another event', () => {
  const ev = { a: 1 };
  const s = C.securityEventSigningString(ev);
  assert.ok(s.startsWith('rem0te-security-event-v1\n'));
  for (const other of [C.eventSigningString(ev), C.alertEventSigningString(ev), C.ticketRequestSigningString(ev)]) assert.notEqual(s, other);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const sig = C.signEd25519(privateKey, s);
  assert.ok(C.verifyEd25519(publicKey, s, sig));
  assert.ok(!C.verifyEd25519(publicKey, C.eventSigningString(ev), sig));
});

console.log('\nthe service and the client, read from source');
const svc = src('apps/api/src/integration/security-share.service.ts');
const share = svc.slice(svc.indexOf('async share('));
const gate = svc.slice(svc.indexOf('async gate('), svc.indexOf('private async snapshot('));
t('share: scope, capabilities, gate, logOrFail REQUESTED, one send, FINISHED, in that order', () => {
  const at = (s) => { const i = share.indexOf(s); assert.ok(i >= 0, s); return i; };
  const order = [
    // Integration (0.186 + 0.189): 0.186 (§176, R01) made scope a visibility check (null) and both
    // capabilities one per-computer check from one grant (canOnEndpoint with SHARE_REQUIRES).
    'this.acl.assertEndpointInScope(actor, id, null)', 'this.acl.canOnEndpoint(actor, ep.id, SHARE_REQUIRES)', 'await this.gate(ep.customerId)',
    'await this.snapshot(ep, Date.now())', "action: 'SECURITY_SHARE_REQUESTED'", 'await sendSecuritySnapshot(gate.peer, ev)', "action: 'SECURITY_SHARE_FINISHED'",
  ].map(at);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.ok(/await this\.audit\.logOrFail\(\{\s*\.\.\.base, action: 'SECURITY_SHARE_REQUESTED'/.test(share));
  assert.equal((share.match(/sendSecuritySnapshot\(/g) || []).length, 1);
  assert.ok(/const SHARE_REQUIRES[^=]*= \[CAP\.SECURITY_VIEW, CAP\.COMPUTERS_EDIT\]/.test(svc), 'SHARE_REQUIRES is security:view and computers:edit');
});
t('the gate checks the integration pause before it asks the peer for anything', () => {
  assert.ok(gate.indexOf("activePause(this.prisma, 'integration', customerId)") > 0);
  assert.ok(gate.indexOf("activePause(this.prisma, 'integration', customerId)") < gate.indexOf('peerOffersSecurity(peer)'));
  assert.ok(gate.indexOf("'NOT_CONFIGURED'") < gate.indexOf('activePause('));
});
t('the client sends only through signer.signedPost, under the feature, with a signed response', () => {
  const cl = src('apps/api/src/integration/security-share.client.ts');
  assert.ok(/signedPost\(peer, 'events', JSON\.stringify\(\{ security_snapshot: ev, signature: signSecuritySnapshot\(ev\) \}\)/.test(cl));
  assert.ok(/verifyPeerResponse\(peer, r\)/.test(cl) && /p\.data\.event_id !== ev\.event_id/.test(cl));
  // 0.189 (§179): the peer's list is read through proposedFeatureActive, after this server's switch.
  assert.ok(/proposedFeatureActive\(SECURITY_SNAPSHOT_FEATURE, caps\.doc\)/.test(cl));
  assert.ok(!/fetch\(|https?\.request/.test(cl));
});
t('the audit meta names no title or text', () => {
  const meta = share.slice(share.indexOf("action: 'SECURITY_SHARE_REQUESTED'"), share.indexOf('const r = await sendSecuritySnapshot'));
  assert.ok(!/title|findings: body\.findings[,\s]|evidence|name/.test(meta.replace(/findings: body\.findings\.length/, '')));
});

console.log('\n"Open in the PSA" links (ux.p1-12)');
t('a host is a plain lower-case DNS name, nothing else', () => {
  assert.equal(L.parseTicketLinkHost(' PSA.Example.com '), 'psa.example.com');
  for (const bad of ['https://psa.example.com', 'psa.example.com/x', 'psa.example.com:443', '10.0.0.1', 'localhost', 'psa.local', 'psa', 'a..b.com', '-x.example.com', 'psa.example.com.', 'user@psa.example.com', 'x.internal', 42, null]) {
    assert.equal(L.parseTicketLinkHost(bad), null, String(bad));
  }
});
t('a ticket URL is a link only when https to exactly that host, with no credentials or port', () => {
  const h = 'psa.example.com';
  assert.equal(L.ticketLink('https://psa.example.com/tickets/42', h), 'https://psa.example.com/tickets/42');
  for (const bad of ['http://psa.example.com/t/1', 'https://evil.example.com/t/1', 'https://psa.example.com.evil.net/t', 'https://user:pw@psa.example.com/t', 'https://psa.example.com:8443/t', 'javascript:alert(1)', 'https://xn--psa.example.com/', 'not a url', null]) {
    assert.equal(L.ticketLink(bad, h), null, String(bad));
  }
  assert.equal(L.ticketLink('https://psa.example.com/t/1', null), null);
});
t('the web copy is byte-identical, and 0142 CHECKs the same host pattern', () => {
  assert.equal(src('apps/web/lib/ticket-link.ts'), src('apps/api/src/psa/ticket-link.ts'));
  const mig = src('apps/api/prisma/migrations/0142_clientst0r_security_ticket_links/migration.sql');
  assert.ok(mig.includes("'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'"));
  const re = new RegExp("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$");
  for (const h of ["psa.example.com", "a.bc", "halo.acme-it.co.uk", "x-1.example.com"]) { assert.ok(re.test(h)); assert.equal(L.parseTicketLinkHost(h), h); }
  for (const h of ["a.b", "-a.example.com", "a-.example.com", "a.example.1com", "a..example.com", "example.c-"]) assert.equal(re.test(h) && h.length >= 4, L.isTicketLinkHost(h), h);
});
t('the server decides the link; the console draws an anchor only from it', () => {
  const ps = src('apps/api/src/psa/psa.service.ts');
  assert.ok(/link: ticketLink\(r\.url, hostFor\(r\)\)/.test(ps));
  assert.ok(/ticketLinkHost = parseTicketLinkHost\(d\.data\.ticketLinkHost\)/.test(ps));
  const web = src('apps/web/components/endpoints/ai-ticket-actions.tsx');
  assert.ok(/t\.link\s*\?\s*<a href=\{t\.link\} target="_blank" rel="noopener noreferrer"/.test(web));
  assert.ok(!/href=\{t\.url\}/.test(web));
});

console.log(`\n${n} passed`);
