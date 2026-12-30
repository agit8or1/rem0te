// Independent expectations for the scratch API runs. Never read production data.
export function perKeyContract(ops) {
  const inventory = ['/api/v1/pub/v1/inventory/snapshots', '/api/v1/pub/v1/inventory/snapshots/{id}'];
  return ops.length === 28 && ops.every(({ op }) => op['x-rate-limit']?.tracker === 'api-key')
    && inventory.every(path => ops.some(({ p, v }) => p === path && v === 'get'));
}

// Allow for timer granularity even when local requests return immediately.
export function eventRequestDelay({ ttl, limit }) {
  if (![ttl, limit].every(n => Number.isSafeInteger(n) && n > 0)) throw new RangeError('Invalid burst window');
  return Math.max(40, Math.ceil(ttl / limit) + 10);
}
