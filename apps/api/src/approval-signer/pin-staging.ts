import { mkdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

/** The operator CLI may run concurrently with another CLI. Acquire the private
 * stage before entering the cleanup block so a competing or stale lock is
 * never touched. Only this lock's scratch file can be unlinked. */
export function withPinStaging(dir: string, publish: (file: string) => boolean): boolean {
  const lock = join(dir, 'update-trust', 'pin.lock');
  const file = join(lock, 'new-root');
  mkdirSync(lock, { mode: 0o700 });
  const cleanup = () => {
    try { unlinkSync(file); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
    // Non-recursive by design. Leave unexpected contents for operator review.
    rmdirSync(lock);
  };

  let result: boolean;
  try {
    result = publish(file);
  } catch (publicationError) {
    try {
      cleanup();
    } catch (cleanupError) {
      throw new AggregateError([publicationError, cleanupError], 'Root pin publication and cleanup both failed', {
        cause: cleanupError,
      });
    }
    throw publicationError;
  }
  cleanup();
  return result;
}
