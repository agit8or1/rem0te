// Independent expectations for the scratch API runs. Never read production data.
export function perKeyContract(ops) {
  const inventory = ['/api/v1/pub/v1/inventory/snapshots', '/api/v1/pub/v1/inventory/snapshots/{id}'];
  return ops.length === 28 && ops.every(({ op }) => op['x-rate-limit']?.tracker === 'api-key')
    && inventory.every(path => ops.some(({ p, v }) => p === path && v === 'get'));
}

export async function customerServices(db, customerId) {
  // Unassigned devices have no customer services. A null ID is not a valid
  // filter for MobileDevice, and omitting the filter would count other tenants.
  if (customerId === null) return [0, 0, 0, null, null, null, 0];
  if (!customerId) throw new Error('Missing customer identifier');
  return Promise.all([
    db.monitorRule.count({ where: { enabled: true, customerId } }),
    db.mdmConnector.count({ where: { enabled: true, customerId } }),
    db.mobileDevice.count({ where: { customerId } }),
    db.sessionRecordingSetting.findUnique({ where: { customerId } }),
    db.localAdminPolicy.findUnique({ where: { customerId } }),
    db.autoRemediationSetting.findUnique({ where: { customerId } }),
    db.autoRemediationRule.count({ where: { customerId, status: 'ACTIVE' } }),
  ]);
}

// Allow for timer granularity even when local requests return immediately.
export function eventRequestDelay({ ttl, limit }) {
  if (![ttl, limit].every(n => Number.isSafeInteger(n) && n > 0)) throw new RangeError('Invalid burst window');
  return Math.max(40, Math.ceil(ttl / limit) + 10);
}
