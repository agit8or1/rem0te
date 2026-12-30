import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { testPeer as makePeer } from './integration-test-peer.mjs';

const events = '/api/integration/v1/events', inference = '/api/integration/v1/inference';
const event = { event: { event_id: 'id' }, signature: { sig: 'sample' } };
const alert = { alert_event: event.event, signature: event.signature };
const input = { input: { evidence_refs: [] } };

async function send(method, url, payload, signed = true) {
  const body = Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload));
  const req = Object.assign([body.subarray(0, 2), body.subarray(2)], { method, url });
  const res = { writeHead(status) { return { end: () => status }; } };
  const route = makePeer((request, bytes) => signed && request === req && bytes.equals(body),
    () => 'event', () => 'inference');
  return route(req, res);
}

test('only exact POST routes accept authenticated messages', async () => {
  assert.equal(await send('POST', events, event), 'event');
  assert.equal(await send('POST', events, alert), 'event');
  assert.equal(await send('POST', inference, input), 'inference');
  for (const path of [events, inference]) {
    assert.equal(await send('GET', path, event), 405);
    assert.equal(await send('POST', path + '?extra', event), 404);
    assert.equal(await send('POST', path, '{', false), 401);
    assert.equal(await send('POST', path, '{'), 400);
  }
});
test('a route cannot substitute another message type or accept an ambiguous envelope', async () => {
  for (const msg of [input, null, {}, { ...event, ...alert }, { ...event, ...input }, { event: event.event }]) {
    assert.equal(await send('POST', events, msg), 400);
  }
  for (const msg of [event, alert, { ...alert, ...input }, { input: {} }]) {
    assert.equal(await send('POST', inference, msg), 400);
  }
});

test('event identifiers and signatures must be nonempty strings before dispatch', async () => {
  for (const value of [true, 42, [], {}, '']) {
    assert.equal(await send('POST', events, { ...event, event: { event_id: value } }), 400);
    assert.equal(await send('POST', events, { ...alert, signature: { sig: value } }), 400);
  }
});

test('unknown paths cannot invoke either callback or consume a body', async () => {
  const unexpected = () => assert.fail('unexpected verification or dispatch');
  const route = makePeer(unexpected, unexpected, unexpected);
  const res = { writeHead(status) { return { end: () => status }; } };
  for (const url of [events + '/', inference + '/events', 'constructor', 'toString', '__proto__']) {
    assert.equal(await route({ method: 'POST', url }, res), 404);
  }
});
