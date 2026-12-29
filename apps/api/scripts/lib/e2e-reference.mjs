// Allow for timer granularity even when local requests return immediately.
export function eventRequestDelay({ ttl, limit }) {
  if (![ttl, limit].every(n => Number.isSafeInteger(n) && n > 0)) throw new RangeError('Invalid burst window');
  return Math.max(40, Math.ceil(ttl / limit) + 10);
}
