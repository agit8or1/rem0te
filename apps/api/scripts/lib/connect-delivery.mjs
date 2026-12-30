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
