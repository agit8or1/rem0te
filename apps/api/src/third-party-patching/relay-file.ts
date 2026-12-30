import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';

/** Read one bounded regular file from the repository resolved by UpdateTrustService.
 * Keep the original bytes for independent signature verification by the signer. */
export function readRelayFile(file: string, limit: number, expected?: { length: number; sha256: string }): Buffer {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size < 1 || st.size > limit || (expected && st.size !== expected.length)) {
      throw new Error('Unexpected update repository file size or type');
    }
    const bytes = Buffer.alloc(st.size);
    let n = 0;
    while (n < bytes.length) {
      const count = readSync(fd, bytes, n, bytes.length - n, null);
      if (!count) throw new Error('Incomplete update repository file');
      n += count;
    }
    if (readSync(fd, Buffer.alloc(1), 0, 1, null)) throw new Error('Update repository file grew during read');
    if (expected && createHash('sha256').update(bytes).digest('hex') !== expected.sha256) {
      throw new Error('Unexpected curated feed digest');
    }
    return bytes;
  } finally { closeSync(fd); }
}
