#!/usr/bin/env node
/**
 * Unit proof of 0.156 (sec.webhooks-remediation-events, §148): the
 * `remediation.closed` security webhook event. Against the compiled code,
 * with in-memory stand-ins; no database, no network.
 *
 *   - webhooks.ts: the closed list is eight, remediation.closed last, with
 *     its source last; it can be subscribed to; the test event still cannot;
 *   - eventData('remediation.closed'): built key by key (ids, the catalog's
 *     category, severity and critical flag, the closed state, three times);
 *     a dismissal never carries a reading time and a resolution always does;
 *     a malformed request id, an unknown control, an open state or a bad
 *     time refuses the whole row; a wider object (a note, a reference, a
 *     person) adds nothing;
 *   - 0143 re-makes the event, delivery and source CHECKs with the same lists
 *     in the same order, its close table has no note, reference or person,
 *     and its closed states are remediation-request.ts CLOSED_STATES;
 *   - SecurityRemediationRequestsService: dismiss and resolvePassed each
 *     insert exactly one close row inside the transaction of their
 *     conditional close, after the write and before the audit row, carrying
 *     ids, the control, the state and the times only; a lost race inserts
 *     nothing.
 *
 *   cd apps/api && npx nest build && node scripts/unit-remediation-webhooks.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const W = require(join(dist, 'security-webhooks/webhooks.js'));
const R = require(join(dist, 'security-center/remediation-request.js'));
const K = require(join(dist, 'security-center/controls.js'));
const { SecurityRemediationRequestsService } = require(join(dist, 'security-center/security-remediation-requests.service.js'));
const sql = readFileSync(join(here, '..', 'prisma/migrations/0143_remediation_closed_events/migration.sql'), 'utf8');
const schema = readFileSync(join(here, '..', 'prisma/schema.prisma'), 'utf8');

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const H = 3_600_000;
const list = (re, src) => [...((src.match(re) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);

section('The closed list: eight events, remediation.closed last');
{
  check(W.WEBHOOK_EVENTS.length === 8 && W.WEBHOOK_EVENTS[7] === 'remediation.closed' && W.WEBHOOK_EVENTS[6] === 'kev.exposure_changed', 'eight events, the seven before it unchanged in order', J(W.WEBHOOK_EVENTS));
  check(W.SOURCES.length === 8 && W.SOURCES[7] === 'remediation_closed' && W.SOURCE_EVENT.remediation_closed === 'remediation.closed', 'its source is remediation_closed, last');
  check(typeof W.EVENT_LABEL['remediation.closed'] === 'string' && /dismissed|resolved/.test(W.EVENT_LABEL['remediation.closed']), 'it has a label in words');
  check(J(W.parseEvents(['remediation.closed', 'finding.status_changed'])) === J(['finding.status_changed', 'remediation.closed']), 'it can be subscribed to (returned in list order)');
  check(W.parseEvents(['webhook.test']) === null && W.parseEvents([...W.WEBHOOK_EVENTS, 'webhook.test']) === null, 'the test event still cannot');
  check(J(W.parseEvents([...W.WEBHOOK_EVENTS])) === J(W.WEBHOOK_EVENTS), 'all eight together');
  check(J(R.CLOSED_STATES) === J(['dismissed', 'resolved']) && R.CLOSED_STATES.every((s) => R.REQUEST_STATES.includes(s)), 'CLOSED_STATES: dismissed and resolved, both request states');
}

section('eventData(remediation.closed): ids, closed values and times, key by key');
{
  const control = K.CONTROLS.find((c) => c.id === 'win.defender.realtime');
  const requested = new Date('2026-12-01T10:00:00.000Z'), closed = new Date('2026-12-02T11:00:00.000Z'), passed = new Date('2026-12-02T10:30:00.000Z');
  const base = { requestId: 'a'.repeat(32), endpointId: 'ep_0000001', controlId: control.id, requestedAt: requested, closedAt: closed };
  const d = W.eventData('remediation.closed', { ...base, state: 'dismissed', passCheckedAt: null });
  check(J(Object.keys(d ?? {})) === J(['request_id', 'device_id', 'control_id', 'category', 'severity', 'critical', 'state', 'requested_at', 'closed_at', 'pass_checked_at']), 'exactly the listed keys, in order', J(d));
  check(d.state === 'dismissed' && d.pass_checked_at === null && d.requested_at === requested.toISOString() && d.closed_at === closed.toISOString()
    && d.category === control.category && d.severity === control.severity && d.critical === (control.critical === true), 'a dismissal: the catalog\'s values, the times, no reading time', J(d));
  const r = W.eventData('remediation.closed', { ...base, state: 'resolved', passCheckedAt: passed });
  check(r && r.state === 'resolved' && r.pass_checked_at === passed.toISOString(), 'a resolution carries the passing reading\'s time', J(r));
  const wide = W.eventData('remediation.closed', { ...base, state: 'dismissed', passCheckedAt: null, note: 'keep this private', externalRef: 'T-9', dismissedById: 'u-1', name: 'host-1' });
  check(J(wide) === J(d) && !/keep this private|T-9|u-1|host-1/.test(J(wide)), 'a wider object adds nothing: never the note, the reference, a person or a name');
  const refused = [
    [{ ...base, state: 'dismissed', passCheckedAt: passed }, 'a dismissal with a reading time'],
    [{ ...base, state: 'resolved', passCheckedAt: null }, 'a resolution without one'],
    [{ ...base, state: 'open', passCheckedAt: null }, 'an open request'],
    [{ ...base, state: 'deleted', passCheckedAt: null }, 'an unlisted state'],
    [{ ...base, requestId: 'not-a-request-id', state: 'dismissed', passCheckedAt: null }, 'a malformed request id'],
    [{ ...base, requestId: 'A'.repeat(32), state: 'dismissed', passCheckedAt: null }, 'an upper-case request id'],
    [{ ...base, controlId: 'win.not.in.catalog', state: 'dismissed', passCheckedAt: null }, 'a control the catalog does not list'],
    [{ ...base, endpointId: 'x', state: 'dismissed', passCheckedAt: null }, 'a malformed device id'],
    [{ ...base, closedAt: new Date(NaN), state: 'dismissed', passCheckedAt: null }, 'an invalid time'],
  ];
  for (const [s, what] of refused) {
    let out;
    try { out = W.eventData('remediation.closed', s); } catch { out = null; }
    check(out === null, `${what}: the whole row is refused`, J(out));
  }
  const body = W.deliveryBody({ id: '11111111-1111-4111-8111-111111111111', type: 'remediation.closed', sequence: 4, occurredAt: closed, businessId: 'biz_00001', data: d });
  check(JSON.parse(body).type === 'remediation.closed' && JSON.parse(body).data.request_id === 'a'.repeat(32), 'it goes into a signed body like every other event');
  const sig = W.signDelivery('s'.repeat(32), '1700000000', body);
  check(W.verifyDelivery('s'.repeat(32), '1700000000', body, sig, 1700000010) === 'ok', 'and verifies the same way');
}

section('0143: the CHECKs re-made with the same lists, and the close table');
{
  check(J(list(/"events" <@ ARRAY\[([^\]]*)\]/, sql)) === J(W.WEBHOOK_EVENTS) && /cardinality\("events"\) BETWEEN 1 AND 8/.test(sql), 'subscriptions: the eight, in order');
  check(J(list(/"SecurityWebhookDelivery_type" CHECK \(\s*"type" IN \(([^)]*)\)\s*\)/, sql)) === J(W.WEBHOOK_EVENTS), 'deliveries: the eight, in order');
  const src = `^(${W.SOURCES.join('|')}):[A-Za-z0-9_-]{8,64}$`;
  check(sql.split(src).length - 1 === 2, 'both source CHECKs: SOURCES, in order', src);
  check(!/'webhook\.test'/.test(sql), 'the test event is in none of them');
  check(sql.includes(`CHECK ("state" IN (${R.CLOSED_STATES.map((s) => `'${s}'`).join(', ')}))`), 'the close table CHECKs CLOSED_STATES, in order');
  const table = sql.split('CREATE TABLE "SecurityRemediationClose"')[1].split(');')[0];
  check(!/"note"|"externalRef"|"dismissedById"|"apiKeyId"/.test(table), 'it has no column for the note, the reference, who dismissed it or the key');
  const model = schema.split('model SecurityRemediationClose {')[1].split('\n}\n')[0];
  check(!/\bnote\b|externalRef|dismissedById|apiKeyId/.test(model.replace(/\/\/\/.*$/gm, '')), 'nor does the Prisma model');
  check(/BEFORE UPDATE ON "SecurityRemediationClose"/.test(sql) && /never edited/.test(sql) && /security_remediation_close_matches/.test(sql), 'every UPDATE is refused, and an insert must match its request\'s stored close');
}

section('SecurityRemediationRequestsService: one close row inside each close\'s transaction');
{
  const asked = new Date(Date.now() - 2 * H);
  const ctl = 'win.defender.realtime';
  const mkTx = (log, lose) => ({
    securityRemediationRequest: { updateMany: async (q) => { log.push(['updateMany', q]); return { count: lose ? 0 : 1 }; } },
    securityRemediationClose: { create: async (q) => { log.push(['close', q]); return q.data; } },
    activityLog: { create: async (q) => { log.push(['activityLog', q]); return q.data; } },
  });
  const audit = { entry: (e) => e };
  // resolvePassed
  for (const lose of [false, true]) {
    const log = [];
    const req = { id: 'b'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', findingId: 'f-1', controlId: ctl, apiKeyId: 'k-1', state: 'open', requestedAt: asked, note: 'secret note', externalRef: 'T-1' };
    const checked = new Date(Date.now() - H);
    const prisma = {
      securityRemediationRequest: { findMany: async () => [req] },
      endpointSecurityFinding: { findMany: async () => [{ id: 'f-1', controlId: ctl, status: 'pass', checkedAt: checked }] },
      $transaction: async (fn) => { log.push(['tx']); return fn(mkTx(log, lose)); },
    };
    const n = await new SecurityRemediationRequestsService(prisma, {}, audit).resolvePassed('ep-1');
    const closes = log.filter((l) => l[0] === 'close');
    if (lose) { check(n === 0 && closes.length === 0, 'resolve: a lost race (the request closed meanwhile) inserts no close row'); continue; }
    const c = closes[0]?.[1]?.data ?? {};
    check(n === 1 && closes.length === 1, 'resolve: one close row');
    check(J(log.map((l) => l[0])) === J(['tx', 'updateMany', 'close', 'activityLog']), 'resolve: the conditional write, then the close row, then the audit row, in one transaction', J(log.map((l) => l[0])));
    check(J(Object.keys(c).sort()) === J(['at', 'controlId', 'customerId', 'endpointId', 'evidenceAt', 'requestId', 'requestedAt', 'state', 'tenantId']), 'resolve: ids, the control, the state and three times only', J(Object.keys(c)));
    const upd = log.find((l) => l[0] === 'updateMany')[1].data;
    check(c.state === 'resolved' && +c.at === +upd.resolvedAt && +c.evidenceAt === +checked && +c.requestedAt === +asked && c.requestId === req.id, 'resolve: the same time as the write, and the passing reading\'s time', J(c));
    check(!/secret note|T-1|k-1/.test(J(c)), 'resolve: never the note, the reference or the key');
  }
  // dismiss
  for (const lose of [false, true]) {
    const log = [];
    const req = { id: 'c'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', findingId: 'f-1', controlId: ctl, apiKeyId: 'k-1', state: 'open', requestedAt: asked, note: 'secret note', externalRef: 'T-1', dismissedAt: null, dismissedById: null };
    const prisma = {
      securityRemediationRequest: {
        findFirst: async () => req,
        findUnique: async () => ({ ...req, state: 'dismissed', dismissedAt: new Date(), dismissedById: 'u-1' }),
      },
      $transaction: async (fn) => { log.push(['tx']); return fn(mkTx(log, lose)); },
    };
    const acl = { assertCapability: () => {}, endpointVisibilityWhere: () => ({}), endpointRestrictionWhere: () => ({}) };
    const svc = new SecurityRemediationRequestsService(prisma, acl, audit);
    let err = null;
    try { await svc.dismiss({ userId: 'u-1', ip: '203.0.113.1', isPlatformAdmin: false }, req.id); } catch (e) { err = e?.response?.code ?? String(e); }
    const closes = log.filter((l) => l[0] === 'close');
    if (lose) { check(err === 'REQUEST_DISMISSED' && closes.length === 0, 'dismiss: a lost race inserts no close row', String(err)); continue; }
    const c = closes[0]?.[1]?.data ?? {};
    check(err === null && closes.length === 1, 'dismiss: one close row', String(err));
    check(J(log.map((l) => l[0])) === J(['tx', 'updateMany', 'close', 'activityLog']), 'dismiss: the conditional write, then the close row, then the audit row, in one transaction', J(log.map((l) => l[0])));
    const upd = log.find((l) => l[0] === 'updateMany')[1].data;
    check(c.state === 'dismissed' && c.evidenceAt === null && +c.at === +upd.dismissedAt && c.requestId === req.id, 'dismiss: the same time as the write, no reading time', J(c));
    check(!/u-1|secret note|T-1|k-1/.test(J(c)) && !('dismissedById' in c), 'dismiss: never who dismissed it, the note, the reference or the key', J(c));
  }
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
