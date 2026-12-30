// The monitor and its alert are committed separately. Observe both in one poll.
export async function checkedWithAlert(readMonitor, readAlert) {
  const monitor = await readMonitor();
  if (!monitor?.lastCheckedAt) return null;
  const alert = await readAlert();
  return alert ? { monitor, alert } : null;
}

// A probe may start between the database assertion and the console request.
// Retry only that transient state. Other responses must reach the assertions.
export function settledConsole(response) {
  const data = response.data;
  return response.status === 200 && data?.sync?.queue?.pending === 3
    && data.sync.circuit === 'half_open' && data.status === 'Offline' ? null : response;
}

export function healthPair(events, x, y) {
  const first = (id) => events.find(e => e.type === 'rem0te.device.health' && e.data.device_id === id);
  const hz = first(x), hy = first(y);
  return hz && hy ? { hz, hy } : null;
}
