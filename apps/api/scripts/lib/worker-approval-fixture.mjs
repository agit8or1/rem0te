import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

// Verify delivery without letting portal data become the simulator's trust source.
export async function verifyApprovalFixture(local, target, download) {
  const expected = Buffer.from(local, 'utf8');
  const digest = createHash('sha256').update(expected).digest('hex');
  if (!expected.length || target?.length !== expected.length || target?.hashes?.sha256 !== digest) {
    throw new Error('Approval target does not match the local signer fixture');
  }
  const response = await download(digest);
  if (response.status !== 200 || response.redirected) {
    throw new Error('Approval fixture download failed');
  }
  if (!expected.equals(Buffer.from(await response.arrayBuffer()))) {
    throw new Error('Delivered approval keys differ from the local signer fixture');
  }
}
