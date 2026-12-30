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

export function pendingForHubs(db, b, c) {
  return db.$queryRaw`SELECT connection_id, reached_attempts::int AS reached, attempts::int AS attempts
    FROM connect_event_queue WHERE connection_id IN (${b}, ${c}) AND status = 'pending'`;
}

export function oneUntouchedPerHub(rows, b, c) {
  return b !== c && rows.length === 2 && [b, c].every(id => rows.some(x => x.connection_id === id))
    && rows.every(x => x.reached === 0 && x.attempts === 0);
}

// Allow for timer granularity even when local requests return immediately.
export function eventRequestDelay({ ttl, limit }) {
  if (![ttl, limit].every(n => Number.isSafeInteger(n) && n > 0)) throw new RangeError('Invalid burst window');
  return Math.max(40, Math.ceil(ttl / limit) + 10);
}

function containsPreviousMinutes(value) {
  if (value === 777 || value === '777') return true;
  return value !== null && typeof value === 'object' && Object.values(value).some(containsPreviousMinutes);
}

// b1 has seven complete days with B. Its older row with A must not
// contribute to any day or total, even if the aggregate still looks right.
export function matchesB1History(data, businessId, dates) {
  const totals = data?.figures?.availability_minutes?.values;
  const rows = data?.series;
  if (!businessId || containsPreviousMinutes(data) || data?.business?.id !== businessId || data.devices !== 1
    || totals?.observed !== 7 * 1440 || totals.online !== 7 * 1440
    || !Array.isArray(rows) || rows.length !== 9 || dates.length !== 9) return false;
  return rows.every((row, i) => {
    const minutes = i < 2 ? 0 : 1440;
    return row?.day === dates[i] && row.availability?.observed === minutes
      && row.availability.online === minutes && row.availability.agent_silent === 0
      && row.availability.offline === 0;
  });
}

export async function rotationSettled(b, c, pending) {
  return b.got('kr1').length === 1 && c.got('kr1').length === 1 && (await pending()).length === 0;
}
