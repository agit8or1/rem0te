import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { verifyApprovalFixture } from './lib/worker-approval-fixture.mjs';

const local = '{"label":"tést"}\n';
const sha256 = createHash('sha256').update(local).digest('hex');
const target = { length: Buffer.byteLength(local), hashes: { sha256 } };
const reply = (body) => ({ status: 200, redirected: false, arrayBuffer: async () => Buffer.from(body) });

test('request the local digest and verify the exact bytes without returning downloaded data', async () => {
  let requests = 0;
  const result = await verifyApprovalFixture(local, target, async (digest) => {
    requests++;
    assert.equal(digest, sha256);
    return reply(local);
  });
  assert.equal(requests, 1);
  assert.equal(result, undefined);
});

test('missing or mismatched target metadata stops before download', async () => {
  for (const bad of [null, {}, { ...target, length: local.length }, { ...target, hashes: { sha256: '0'.repeat(64) } }]) {
    await assert.rejects(verifyApprovalFixture(local, bad, assert.fail), /does not match/);
  }
});

test('error and redirected responses are rejected even with the right bytes', async () => {
  for (const fields of [{ status: 404 }, { status: 302 }, { redirected: true }]) {
    await assert.rejects(verifyApprovalFixture(local, target, async () => ({ ...reply(local), ...fields })), /download failed/);
  }
});

test('empty, truncated and substituted approval documents are rejected', async () => {
  for (const body of ['', local.trim(), local.replace('tést', 'tésx')]) {
    await assert.rejects(verifyApprovalFixture(local, target, async () => reply(body)), /differ/);
  }
});
