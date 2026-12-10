#!/usr/bin/env node
/**
 * Unit tests for 0.173 (§163, cs.ticket-subject-links): ticket links for a
 * device's security findings and state. No database, no network; CI runs it
 * after the build. The behavioural suite is e2e-ticket-subject-links.mjs.
 *
 *   cd apps/api && npx nest build && node scripts/unit-ticket-subject-links.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..', '..', '..');
const dist = path.join(here, '..', 'dist');
const L = require(path.join(dist, 'psa', 'subject-links.js'));
const CT = require(path.join(dist, 'security-center', 'controls.js'));
const src = (p) => readFileSync(path.join(root, p), 'utf8');
const code = (x) => x.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const ts = require('typescript');

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`  ✓ ${name}`); };
const NOW = Date.parse('2026-12-10T12:00:00Z');
const HOUR = 3_600_000, DAY = 24 * HOUR;

console.log('the closed lists');
t('finding states are controls.ts CONTROL_STATUSES, in order', () => assert.deepEqual([...L.FINDING_STATES], [...CT.CONTROL_STATUSES]));
t('device states are connectivity.ts\'s three, in order', () => {
  const c = src('apps/api/src/common/connectivity.ts');
  const m = c.match(/export type Connectivity = ([^;]+);/);
  assert.ok(m, 'Connectivity type');
  assert.deepEqual([...m[1].matchAll(/'([a-z_]+)'/g)].map((x) => x[1]), [...L.DEVICE_STATES]);
});
const mig = src('apps/api/prisma/migrations/0154_ticket_subject_links/migration.sql');
t('0154 CHECKs the same sources, kinds, states and control id pattern', () => {
  const ticket = mig.match(/"TicketSubjectLink_ticket" CHECK \(([\s\S]*?)\n {2}\),/)[1];
  assert.deepEqual([...ticket.matchAll(/"ticketSource" = '([a-z0-9]+)'/g)].map((x) => x[1]), [...L.TICKET_SOURCES]);
  const subj = mig.match(/"TicketSubjectLink_subject" CHECK \(([\s\S]*?)\n {2}\),/)[1];
  assert.deepEqual([...subj.matchAll(/"subjectKind" = '([a-z]+)'/g)].map((x) => x[1]), [...L.SUBJECT_KINDS]);
  const lists = [...subj.matchAll(/"observedStatus" IN \(([^)]*)\)/g)].map((x) => [...x[1].matchAll(/'([a-z_]+)'/g)].map((y) => y[1]));
  assert.deepEqual(lists, [[...L.FINDING_STATES], [...L.DEVICE_STATES]]);
  assert.ok(subj.includes(`'${L.CONTROL_ID_RE.source}'`), 'the control id pattern is the module\'s');
});
t('every catalog control id passes CONTROL_ID_RE', () => { for (const c of CT.CONTROLS) assert.ok(L.CONTROL_ID_RE.test(c.id), c.id); });
t('the table stores no text: no evidence, basis, fingerprint, title, name, host, subject, body, reference or url column', () => {
  const table = mig.match(/CREATE TABLE "TicketSubjectLink" \(([\s\S]*?)\n\);/)[1];
  const cols = [...table.matchAll(/^\s+"([A-Za-z]+)"\s+[A-Z]/gm)].map((x) => x[1]);
  assert.deepEqual(cols, ['id', 'tenantId', 'customerId', 'endpointId', 'ticketSource', 'psaTicketId', 'integrationRequestId', 'subjectKind', 'controlId', 'observedStatus', 'observedAt', 'linkedById', 'linkedAt', 'unlinkedById', 'unlinkedAt']);
});

console.log('parseLinkInput is strict');
const psa = { source: 'psa', id: 'clx0abc123' };
t('a finding and a device subject parse', () => {
  assert.deepEqual(L.parseLinkInput({ ticket: psa, subject: { kind: 'finding', controlId: 'win.defender.realtime' } }).value.subject, { kind: 'finding', controlId: 'win.defender.realtime' });
  assert.deepEqual(L.parseLinkInput({ ticket: { source: 'clientst0r', id: 'abc' }, subject: { kind: 'device' } }).value.subject, { kind: 'device' });
});
t('anything else is refused, never repaired', () => {
  for (const bad of [
    null, [], 'x', {},
    { ticket: psa, subject: { kind: 'device' }, evidence: 'x' },
    { ticket: { ...psa, ref: 'T-1' }, subject: { kind: 'device' } },
    { ticket: { source: 'zendesk', id: 'a' }, subject: { kind: 'device' } },
    { ticket: { source: 'psa', id: 'a b' }, subject: { kind: 'device' } },
    { ticket: { source: 'psa', id: 'x'.repeat(65) }, subject: { kind: 'device' } },
    { ticket: psa, subject: { kind: 'alert' } },
    { ticket: psa, subject: { kind: 'device', controlId: 'a' } },
    { ticket: psa, subject: { kind: 'finding' } },
    { ticket: psa, subject: { kind: 'finding', controlId: 'Win.Defender' } },
    { ticket: psa, subject: { kind: 'finding', controlId: '../etc' } },
    { ticket: psa, subject: { kind: 'finding', controlId: 'a', title: 'x' } },
  ]) {
    const r = L.parseLinkInput(bad);
    assert.equal(r.ok, false, JSON.stringify(bad));
    assert.equal(r.code, 'INVALID_REQUEST');
  }
});

console.log('freshness');
const obs = { status: 'fail', at: new Date(NOW - HOUR) };
const fr = (status, ageMs, limit = 4 * DAY) => L.findingFreshness(obs, { status, checkedAt: new Date(NOW - ageMs), freshnessMs: limit }, NOW);
t('the same status, fresh: current', () => assert.equal(fr('fail', HOUR).freshness, 'current'));
t('another status, fresh: changed, with the status now', () => { const r = fr('pass', 0); assert.equal(r.freshness, 'changed'); assert.equal(r.currentStatus, 'pass'); assert.equal(r.newerReading, true); });
t('past its control\'s limit: stale and unknown, even when it stored the same failure', () => { const r = fr('fail', 5 * DAY); assert.equal(r.freshness, 'stale'); assert.equal(r.currentStatus, 'unknown'); });
t('past its limit and stored passing: still stale, never "fixed"', () => assert.equal(fr('pass', 5 * DAY).freshness, 'stale'));
t('no check time: stale', () => assert.equal(L.findingFreshness(obs, { status: 'fail', checkedAt: null, freshnessMs: DAY }, NOW).freshness, 'stale'));
t('a status outside the list reads unknown: changed from fail, never pass', () => { const r = fr('weird', 0); assert.equal(r.currentStatus, 'unknown'); assert.equal(r.freshness, 'changed'); });
t('no finding: gone', () => { const r = L.findingFreshness(obs, null, NOW); assert.equal(r.freshness, 'gone'); assert.equal(r.currentStatus, null); });
t('device: the same state is current, another changed', () => {
  assert.equal(L.deviceFreshness({ status: 'online', at: new Date(NOW - HOUR) }, { state: 'online', lastSeenAt: new Date(NOW) }).freshness, 'current');
  const r = L.deviceFreshness({ status: 'online', at: new Date(NOW - HOUR) }, { state: 'offline', lastSeenAt: new Date(NOW - HOUR) });
  assert.equal(r.freshness, 'changed'); assert.equal(r.currentStatus, 'offline'); assert.equal(r.newerReading, false);
});
t('every freshness has words', () => assert.deepEqual(Object.keys(L.FRESHNESS_WORDS), [...L.FRESHNESS]));

console.log('the module, the service and the console (static)');
const mod = code(src('apps/api/src/psa/subject-links.ts'));
t('subject-links.ts imports nothing and reads no clock', () => { assert.ok(!/\bimport\b|\brequire\(/.test(mod)); assert.ok(!/Date\.now|new Date\(\)/.test(mod)); });
const svc = code(src('apps/api/src/psa/subject-links.service.ts'));
t('linking: scope, parse, tickets:create, the ticket, then logOrFail before the one create', () => {
  const link = svc.slice(svc.indexOf('async link('), svc.indexOf('async unlink('));
  const order = ['assertEndpointInScope', 'parseLinkInput', 'CAP.TICKETS_CREATE', 'TICKET_NOT_FOUND', 'FINDING_NOT_FOUND', 'logOrFail', 'ticketSubjectLink.create'].map((k) => link.indexOf(k));
  assert.ok(order.every((x) => x >= 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  assert.equal((svc.match(/ticketSubjectLink\.create\(/g) ?? []).length, 1);
});
t('unlinking: a conditional updateMany from unlinkedAt null with its audit row in one transaction', () => {
  const un = svc.slice(svc.indexOf('async unlink('));
  assert.ok(/\$transaction\(async \(tx\) =>[\s\S]*tx\.ticketSubjectLink\.updateMany\(\{ where: \{ id: row\.id, endpointId: ep\.id, unlinkedAt: null \}[\s\S]*tx\.activityLog\.create/.test(un));
  assert.ok(!/ticketSubjectLink\.(update|delete|deleteMany|upsert)\(/.test(svc));
});
t('the audit meta names ids and closed values only', () => {
  const meta = svc.match(/const meta = \{([\s\S]*?)\};/)[1];
  const keys = [...meta.matchAll(/(?:^|,)\s*(\w+)(?=\s*[:,]|\s*$)/g)].map((x) => x[1]).sort();
  assert.deepEqual(keys, ['controlId', 'observedAt', 'observedStatus', 'subjectKind', 'ticketId', 'ticketSource']);
  assert.ok(!/evidence|basis|fingerprint|title|hostname|subject:/.test(meta));
});
t('nothing in the service sends: no peer, PSA driver, HTTP or containment', () => assert.ok(!/signedPost|safePost|drv\.send|fetch\(|PsaService|ContainmentService/.test(svc)));
t('the read selects no evidence, basis or fingerprint', () => assert.ok(!/evidence|basis|fingerprint/.test(svc)));

const webLib = src('apps/web/lib/ticket-subject-links.ts');
const js = ts.transpileModule(webLib, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
const W = { exports: {} };
new Function('module', 'exports', js)(W, W.exports);
t('the console\'s words are the server\'s, and the lib is pure', () => {
  assert.ok(!/\brequire\(/.test(js) && !/Date\.now|fetch\(/.test(code(webLib)));
  assert.deepEqual(Object.keys(W.exports.FRESHNESS_VIEW), [...L.FRESHNESS]);
  for (const k of L.FRESHNESS) assert.equal(W.exports.FRESHNESS_VIEW[k].label, L.FRESHNESS_WORDS[k]);
  for (const s of [...L.FINDING_STATES, ...L.DEVICE_STATES]) assert.ok(W.exports.STATE_WORDS[s], s);
  assert.equal(W.exports.stateWord(null), 'Not reported');
});
t('standalone: the card is drawn only with a ticket or a link', () => {
  assert.equal(W.exports.cardShown({ links: [], tickets: [] }), false);
  assert.equal(W.exports.cardShown(undefined), false);
  assert.equal(W.exports.cardShown({ links: [], tickets: [{}] }), true);
  const card = src('apps/web/components/endpoints/workspace/ticket-links-card.tsx');
  assert.ok(/if \(!allowed \|\| !cardShown\(d\) \|\| !d\) return null;/.test(card));
  assert.ok(!/window\.confirm|amber|yellow|orange|emerald/.test(card));
});

console.log(`\nunit-ticket-subject-links: ${n} passed`);
