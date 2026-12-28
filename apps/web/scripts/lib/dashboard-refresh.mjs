// Independently count the work rows in this refresh. Multiple issues on a
// device share a row, including offline and silent device notifications.
function queueSize(data) {
  if (!Array.isArray(data?.queue?.items)) return null;
  const keys = new Set();
  for (const item of data.queue.items) {
    if (item?.device ? !item.device.id : !item?.key) return null;
    keys.add(item.device ? 'device:' + item.device.id : item.key);
  }
  if (data.devices) {
    if (!Array.isArray(data.attention)) return null;
    for (const item of data.attention) {
      if (!item?.device?.id) return null;
      const status = item.connectivity ?? (item.isOnline ? 'online' : 'offline');
      if (status === 'offline' || status === 'agent_silent') keys.add('device:' + item.device.id);
    }
  }
  return keys.size;
}

export function keptDashboardPage({ list, before, after, focus, want, rows, total, overview }) {
  const match = /^Showing ([1-9][0-9]*)–([1-9][0-9]*) of ([1-9][0-9]*)$/.exec(before);
  if (!match || focus !== want) return false;
  const [, first, last, previous] = match.map(Number);
  const expected = list === 'queue' ? queueSize(overview) : previous;
  return expected !== null && last >= first && last <= previous && last <= expected
    && rows === last - first + 1 && total === expected
    && after === 'Showing ' + first + '–' + last + ' of ' + expected;
}
