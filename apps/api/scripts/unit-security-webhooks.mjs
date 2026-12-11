#!/usr/bin/env node
// Tests for security event webhooks (0.132, sec.webhooks, §124), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-webhooks.mjs
//
// No database and no network. Covered: the closed event list (and that
// migration 0121, the confirm catalog and the sweep agree with it); what an
// event may carry (ids, listed values and times; a wider source object adds
// nothing; anything else refuses the row); the signature (the PSA webhook's
// construction, verified in constant time, a stale timestamp refused, the
// body bound); retry timing and expiry; the subscription, secret and label
// rules; result codes that never carry a server's text; the sweep's off
// switch; and the module's purity.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const W = dist('security-webhooks', 'webhooks.js');
const K = dist('security-center', 'controls.js');
const SW = dist('security-webhooks', 'security-webhook-sweep.service.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const EP = 'cmendpoint00000001';
const CTRL = K.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
const CRIT = K.CONTROLS.find((c) => c.critical);
const T = Date.UTC(2026, 11, 6, 10, 0, 0);

// ── The closed list ─────────────────────────────────────────────────────────
{
  // 0.134 (§126) appended exception.expiring and score.band_changed, and 0.136 (§128) kev.exposure_changed; the first four keep their order.
  check('eight events, in order (0.156 added remediation.closed)', j(W.WEBHOOK_EVENTS) === j(['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed', 'remediation.closed']));
  check('the test event is not subscribable', !W.WEBHOOK_EVENTS.includes(W.TEST_EVENT) && W.TEST_EVENT === 'webhook.test' && j(W.BODY_TYPES) === j([...W.WEBHOOK_EVENTS, 'webhook.test']));
  check('every event has a label', W.WEBHOOK_EVENTS.every((e) => typeof W.EVENT_LABEL[e] === 'string' && W.EVENT_LABEL[e].length > 10));
  check('each source maps to one event', j(Object.values(W.SOURCE_EVENT)) === j(W.WEBHOOK_EVENTS) && j(W.SOURCES) === j(Object.keys(W.SOURCE_EVENT)));
  check('delivery states, in order', j(W.DELIVERY_STATES) === j(['pending', 'delivered', 'failed', 'expired', 'cancelled']));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0121_security_webhooks', 'migration.sql'), 'utf8');
  // The lists as 0143 (0.156) re-made them, after 0125 (0.136) and 0123 (0.134); the rest of 0121 is unchanged.
  const sql123 = readFileSync(join(here, '..', 'prisma', 'migrations', '0143_remediation_closed_events', 'migration.sql'), 'utf8');
  const arrIn = (src, re) => [...(re.exec(src)?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
  const arr = (re) => arrIn(sql, re);
  check('0143: a webhook subscribes to the eight, at least one', j(arrIn(sql123, /"events" <@ ARRAY\[([^\]]*)\]/)) === j(W.WEBHOOK_EVENTS) && /cardinality\("events"\) BETWEEN 1 AND 8/.test(sql123));
  check('0143: a delivery is one of the eight (never the test)', j(arrIn(sql123, /"SecurityWebhookDelivery_type" CHECK \(\s*"type" IN \(([^)]*)\)\s*\)/)) === j(W.WEBHOOK_EVENTS));
  check('0121: the delivery states', j(arr(/"SecurityWebhookDelivery_state" CHECK \("state" IN \(([^)]*)\)\)/)) === j(W.DELIVERY_STATES));
  check('0121: attempts bounded by MAX_ATTEMPTS', new RegExp(`"attempts" BETWEEN 0 AND ${W.MAX_ATTEMPTS}`).test(sql));
  check('0143: source keys name the eight sources', (sql123.match(/\^\(finding\|exception_granted\|exception_ended\|drift\|exception_expiring\|score_band\|kev_exposure\|remediation_closed\):/g) ?? []).length === 2 && W.SOURCES.join('|') === 'finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure|remediation_closed');
  check('0121: a live webhook has a URL and a secret; a deleted one neither, and is off', /"deletedAt" IS NULL AND "url" IS NOT NULL AND "secretEnc" IS NOT NULL/.test(sql) && /"deletedAt" IS NOT NULL AND "url" IS NULL AND "secretEnc" IS NULL AND "enabled" = false/.test(sql));
  check('0121: creates no webhook (off by default)', !/INSERT INTO "SecurityWebhook"/i.test(sql));
  const cat = src('security-controls', 'confirm-catalog.ts');
  check('the confirm key security.webhook is in the catalog, default off', /key: 'security\.webhook', group: 'Security & access', label: 'Security webhooks', default: 'off'/.test(cat));
}

// ── What an event may carry ─────────────────────────────────────────────────
{
  const f = W.eventData('finding.status_changed', { endpointId: EP, controlId: CTRL.id, fromStatus: 'pass', toStatus: 'fail', checkedAt: T,
    fingerprint: 'a'.repeat(64), evidence: 'C:\\Users\\alice', basis: { x: 1 }, reason: 'because', name: 'ALICE-PC' });
  check('finding: exactly the listed keys', j(Object.keys(f)) === j(['device_id', 'control_id', 'category', 'severity', 'critical', 'from_status', 'to_status', 'checked_at']), j(f));
  check('finding: category and severity are the catalog\'s', f.category === CTRL.category && f.severity === CTRL.severity && f.critical === false);
  check('finding: a wider source object adds nothing (no fingerprint, evidence, basis, reason, name)', !/fingerprint|evidence|basis|reason|ALICE|alice|aaaa/.test(j(f)));
  check('finding: a critical control says so', W.eventData('finding.status_changed', { endpointId: EP, controlId: CRIT.id, fromStatus: null, toStatus: 'fail', checkedAt: T })?.critical === true);
  check('finding: an unknown control refuses the row', W.eventData('finding.status_changed', { endpointId: EP, controlId: 'win.nope.nope', fromStatus: 'pass', toStatus: 'fail', checkedAt: T }) === null);
  check('finding: an unlisted status refuses the row', W.eventData('finding.status_changed', { endpointId: EP, controlId: CTRL.id, fromStatus: 'pass', toStatus: 'failing', checkedAt: T }) === null);
  check('finding: a device id that is not an id refuses the row', W.eventData('finding.status_changed', { endpointId: 'ALICE PC', controlId: CTRL.id, fromStatus: 'pass', toStatus: 'fail', checkedAt: T }) === null);
  check('finding: notable only from or to fail', W.findingNotable('pass', 'fail') && W.findingNotable('fail', 'unknown') && W.findingNotable(null, 'fail')
    && !W.findingNotable('pass', 'unknown') && !W.findingNotable(null, 'pass') && !W.findingNotable('fail', 'fail'));

  const base = { exceptionId: 'exc0000000000001', controlId: CTRL.id, scopeKind: 'endpoint', endpointId: EP, groupId: null, expiresAt: T + 86_400_000, reason: 'the reason', createdById: 'user000000001', fingerprint: 'b'.repeat(64) };
  const g = W.eventData('exception.granted', base);
  check('exception.granted: exactly the listed keys, never the reason, who or the fingerprint', j(Object.keys(g)) === j(['exception_id', 'control_id', 'scope', 'device_id', 'group_id', 'expires_at']) && !/reason|user0|bbbb/.test(j(g)), j(g));
  const e = W.eventData('exception.ended', { ...base, cause: 'evidence_changed', endedAt: T, endedById: 'user000000002' });
  check('exception.ended: adds the cause and the time, never who ended it', j(Object.keys(e)) === j(['exception_id', 'control_id', 'scope', 'device_id', 'group_id', 'expires_at', 'cause', 'ended_at']) && !/user0/.test(j(e)));
  check('exception.ended: an unlisted cause refuses the row', W.eventData('exception.ended', { ...base, cause: 'because I said so', endedAt: T }) === null);
  check('exception: an unlisted scope refuses the row', W.eventData('exception.granted', { ...base, scopeKind: 'site' }) === null);
  check('exception: a customer-wide one has no device', j(W.eventData('exception.granted', { ...base, scopeKind: 'customer', endpointId: null })).includes('"device_id":null'));

  const d = W.eventData('policy.drift', { policyId: 'pol000000000001', revision: 3, endpointId: EP, fromState: 'compliant', toState: 'not_compliant', name: 'Workstations', reason: 'x' });
  check('policy.drift: exactly the listed keys, never the policy\'s name or a reason', j(Object.keys(d)) === j(['policy_id', 'revision', 'device_id', 'from_state', 'to_state']) && !/Workstations|reason/.test(j(d)), j(d));
  check('policy.drift: an unlisted state refuses the row', W.eventData('policy.drift', { policyId: 'pol000000000001', revision: 3, endpointId: EP, fromState: 'compliant', toState: 'mostly' }) === null);
  check('policy.drift: a revision that is not a positive whole number refuses the row', W.eventData('policy.drift', { policyId: 'pol000000000001', revision: 0, endpointId: EP, fromState: null, toState: 'conflict' }) === null);
  check('policy.drift: notable only into or out of non-compliance or a conflict', W.driftNotable('compliant', 'not_compliant') && W.driftNotable('conflict', 'compliant') && W.driftNotable(null, 'conflict')
    && !W.driftNotable(null, 'compliant') && !W.driftNotable('compliant', 'unknown') && !W.driftNotable('not_compliant', 'not_compliant'));

  const body = W.deliveryBody({ id: '7d3c3b8e-7b7a-4c62-9d2e-2f4b9f1b3a10', type: 'finding.status_changed', sequence: 7, occurredAt: T, businessId: 'cust000000000001', data: f });
  const parsed = JSON.parse(body);
  check('the body: id, type, version, sequence, time, business and data, nothing else', j(Object.keys(parsed)) === j(['id', 'type', 'version', 'sequence', 'occurred_at', 'business_id', 'data']) && parsed.version === 1 && parsed.sequence === 7);
  check('the body fits the stored column (4 KB)', Buffer.byteLength(body) < 4096);
  check('the same input gives the same bytes', body === W.deliveryBody({ id: '7d3c3b8e-7b7a-4c62-9d2e-2f4b9f1b3a10', type: 'finding.status_changed', sequence: 7, occurredAt: T, businessId: 'cust000000000001', data: f }));
}

// ── Signing ─────────────────────────────────────────────────────────────────
{
  const secret = 'a-test-secret-0123456789';
  const body = '{"id":"x","type":"webhook.test"}';
  const ts = String(Math.floor(T / 1000));
  const sig = W.signDelivery(secret, ts, body);
  check('the signature is the PSA webhook\'s construction: sha256=HMAC(secret, "<ts>.<body>")', sig === `sha256=${createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`);
  const now = Number(ts);
  check('a receiver accepts the right signature', W.verifyDelivery(secret, ts, body, sig, now) === 'ok');
  check('another secret is refused', W.verifyDelivery('another-secret-0123456', ts, body, sig, now) === 'bad_signature');
  check('one changed byte of the body is refused', W.verifyDelivery(secret, ts, body.replace('test', 'tesT'), sig, now) === 'bad_signature');
  check('a replay with a new timestamp but the old signature is refused', W.verifyDelivery(secret, String(now + 10), body, sig, now + 10) === 'bad_signature');
  check('a timestamp outside five minutes is stale', W.verifyDelivery(secret, ts, body, sig, now + W.REPLAY_WINDOW_SECONDS + 1) === 'stale' && W.verifyDelivery(secret, ts, body, sig, now - W.REPLAY_WINDOW_SECONDS - 1) === 'stale');
  check('a malformed timestamp is stale, a short signature refused', W.verifyDelivery(secret, 'abc', body, sig, now) === 'stale' && W.verifyDelivery(secret, ts, body, 'sha256=00', now) === 'bad_signature');
}

// ── Retries and expiry ──────────────────────────────────────────────────────
{
  const waits = [1, 2, 3, 4, 5].map((a) => W.nextAttemptAt(a, 0));
  check('backoff: 1 min, 5 min, 15 min, 1 h, 4 h', j(waits) === j([60_000, 300_000, 900_000, 3_600_000, 14_400_000]), j(waits));
  check('no try after MAX_ATTEMPTS (6)', W.MAX_ATTEMPTS === 6 && W.nextAttemptAt(6, 0) === null && W.nextAttemptAt(7, 0) === null);
  check('the test scale only shortens', W.nextAttemptAt(1, 0, 0.001) === 60 && W.nextAttemptAt(1, 0, 0.000001) === 1);
  check('expiry is 72 hours', W.EXPIRY_MS === 72 * 3_600_000 && !W.expired(T, T + W.EXPIRY_MS) && W.expired(T, T + W.EXPIRY_MS + 1));
  check('bounded: 1000 waiting per webhook, 5 webhooks per business, 10 s, 4 KB', W.MAX_PENDING === 1000 && W.MAX_WEBHOOKS_PER_BUSINESS === 5 && W.SEND_TIMEOUT_MS === 10_000 && W.RESPONSE_MAX_BYTES === 4096);
}

// ── Subscription, secret, label, result ─────────────────────────────────────
{
  check('events: a subset, put in the list\'s order', j(W.parseEvents(['policy.drift', 'finding.status_changed'])) === j(['finding.status_changed', 'policy.drift']));
  check('events: none, a repeat, the test or an unknown one is refused',
    W.parseEvents([]) === null && W.parseEvents(['policy.drift', 'policy.drift']) === null && W.parseEvents(['webhook.test']) === null && W.parseEvents(['finding.created']) === null && W.parseEvents('policy.drift') === null);
  check('secret: 16–256 printable characters, no spaces', W.secretOk('x'.repeat(16)) && W.secretOk('x'.repeat(256)) && !W.secretOk('x'.repeat(15)) && !W.secretOk('x'.repeat(257)) && !W.secretOk('sixteen chars ok!') && !W.secretOk(1234567890123456));
  check('label: trimmed, up to 60, no control or direction characters', W.cleanLabel('  HaloPSA  ') === 'HaloPSA' && W.cleanLabel('') === null && W.cleanLabel(null) === null
    && W.cleanLabel('x'.repeat(61)) === undefined && W.cleanLabel('a\nb') === undefined && W.cleanLabel('a\u202eb') === undefined && W.cleanLabel(5) === undefined);
  check('a result is an HTTP status or a short code, never the server\'s text', W.resultCode({ status: 502 }) === 'HTTP 502' && W.resultCode({ code: 'TLS_FAILED' }) === 'TLS_FAILED' && W.resultCode({ code: '<html>oops</html>' }) === 'NETWORK');
}

// ── The sweep's switch ──────────────────────────────────────────────────────
{
  const c = (env) => SW.webhookSweepConfig(env);
  check('on unless exactly off', c({}).enabled && !c({ SECURITY_WEBHOOK_SWEEP: 'off' }).enabled && c({ SECURITY_WEBHOOK_SWEEP: 'OFF' }).enabled);
  check('the pace: 15 s by default, at least 10 s outside tests', c({}).seconds === 15 && c({ SECURITY_WEBHOOK_SWEEP_SECONDS: '1' }).seconds === 10 && c({ NODE_ENV: 'test', SECURITY_WEBHOOK_SWEEP_SECONDS: '1' }).seconds === 1);
  check('the backoff scale only under NODE_ENV=test', c({ SECURITY_WEBHOOK_BACKOFF_SCALE: '0.001' }).scale === 1 && c({ NODE_ENV: 'test', SECURITY_WEBHOOK_BACKOFF_SCALE: '0.001' }).scale === 0.001 && c({ NODE_ENV: 'test', SECURITY_WEBHOOK_BACKOFF_SCALE: '5' }).scale === 1);
}

// ── Purity ──────────────────────────────────────────────────────────────────
{
  const s = src('security-webhooks', 'webhooks.ts');
  const code = s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const imports = [...s.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
  check('webhooks.ts imports only node:crypto and the Center\'s pure lists', j(imports) === j(['node:crypto', '../security-center/controls', '../security-center/exceptions', '../security-center/policies', '../security-center/exception-reminders', '../security-center/scores', '../security-center/band-changes', '../security-center/kev-exposure', '../security-center/remediation-request']), j(imports));
  check('webhooks.ts reads no clock, environment or network', !/Date\.now\(|new Date\(\)|process\.|fetch\(|require\(|https?:\/\//.test(code));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-webhooks: ${passed} passed`);
