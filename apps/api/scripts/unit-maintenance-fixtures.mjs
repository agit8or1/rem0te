import assert from 'node:assert/strict';
import test from 'node:test';
import { withheldAudit, movedDeviceAuditOK, canaryRefusalAudit, installSettled, refusedDisk, supportsDiskFixture } from './lib/maintenance-fixtures.mjs';

test('released simulators without -disk must still receive the signed envelope', () => {
  for (const tag of ['v0.64.0', 'v0.67.0', 'v0.68.3', 'v0.292.99']) {
    assert.equal(supportsDiskFixture(tag), false);
  }
  for (const tag of ['', 'v0.293.0', 'v0.296.2', 'v1.0.0']) assert.equal(supportsDiskFixture(tag), true);
  assert.throws(() => supportsDiskFixture('invalid'));
});

test('only refusal for an unknown action is valid on an older simulator', () => {
  assert.equal(refusedDisk({ outcome: 'refused', reason: 'unknown_action' }), true);
  assert.equal(refusedDisk({ outcome: 'refused', reason: 'bad_signature' }), false);
  assert.equal(refusedDisk({ outcome: 'succeeded' }), false);
  assert.equal(refusedDisk(undefined), false);
});

test('the transient dispatch claim is not the install result', () => {
  const states = [undefined, { status: 'waiting' }, { status: 'dispatched', code: 'dispatching' },
    { status: 'succeeded', code: 'nothing_eligible' }];
  assert.equal(states.find(installSettled), states[3]);
  assert.equal(installSettled({ status: 'failed' }), true);
});

test('a deferred canary waits for the matching audit even after the policy changes', async () => {
  const entry = { metadata: { code: 'canary_deferred', deploymentId: 'current', ring: 0 } };
  const stale = [null, { ...entry.metadata, deploymentId: 'older' }, { ...entry.metadata, ring: 1 },
    { ...entry.metadata, code: 'awaiting_person' }].map((metadata) => ({ metadata }));
  const poll = async (_name, read, ms) => {
    assert.equal(ms, 10_000);
    for (let i = 0; i < 3; i++) {
      const match = await read();
      if (match) return match;
    }
    return null;
  };
  let reads = 0;
  const audits = async (action, id) => {
    assert.equal(action, 'PATCH_POLICY_REFUSED');
    assert.equal(id, 'policy');
    return ++reads === 3 ? [...stale, entry] : stale;
  };
  assert.equal(await canaryRefusalAudit(poll, audits, 'policy', 'current'), entry);
  assert.equal(reads, 3);
  assert.equal(await canaryRefusalAudit(poll, async () => stale, 'policy', 'current'), null);
});

test('withholding is visible before its audit, which must describe this event without payload data', async () => {
  const row = { metadata: { kind: 'integrationEvent', peerId: 'peer', reason: 'DEVICE_MOVED' } };
  const poll = async (read, ms) => {
    assert.equal(ms, 10_000);
    return await read() ?? await read();
  };
  let reads = 0;
  const activityLog = { findFirst: async ({ where }) => {
    assert.deepEqual(where, { action: 'INTEGRATION_EVENT_WITHHELD', resourceId: 'event' });
    return ++reads === 1 ? null : row;
  } };
  const result = await withheldAudit(poll, activityLog, 'event');
  assert.equal(reads, 2);
  assert.ok(movedDeviceAuditOK(result, 'peer'));
  assert.equal(await withheldAudit(poll, { findFirst: async () => null }, 'event'), null);
  assert.equal(movedDeviceAuditOK(null, 'peer'), false);
  for (const change of [{ reason: 'REQUESTER_REVOKED' }, { peerId: 'other' },
    { kind: 'integrationAlertEvent' }, { marker: 'payload' }, { body: {} }]) {
    const bad = { metadata: { ...row.metadata, ...change } };
    let calls = 0;
    const first = await withheldAudit(poll, { findFirst: async () => ++calls === 1 ? bad : row }, 'event');
    assert.equal(calls, 1);
    assert.equal(movedDeviceAuditOK(first, 'peer'), false);
  }
});
