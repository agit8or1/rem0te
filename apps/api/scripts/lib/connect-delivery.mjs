// The peer records an accepted event before returning HTTP 200. The worker
// can only persist delivery after that response. Poll both within one budget.
export async function committedDelivery(db, connectionId, eventId) {
  if (!eventId) return null;
  const [row] = await db.$queryRaw`
    SELECT status, reached_attempts::int AS reached, attempts::int AS attempts
    FROM connect_event_queue
    WHERE connection_id = ${connectionId} AND event_id = ${eventId}`;
  return row?.status === 'delivered' ? row : null;
}

// With the fast test clock the first probe can land during a fixed sleep.
// Observe its persisted failure, not the temporary half-open state.
export function offlineAfterProbe(state) {
  return state?.circuit === 'open' && state.step >= 2 && !!state.nextProbeAt;
}

export async function recoveredDeliveries(db, connectionId, ids) {
  if (!ids.length || ids.some((id) => !id)) return false;
  for (const id of ids) {
    if (!await committedDelivery(db, connectionId, id)) return false;
  }
  const state = await db.connectSyncState.findUnique({ where: { connectionId } });
  return state?.circuit === 'closed' && !!state.lastDeliveryAt;
}
