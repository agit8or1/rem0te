// The worker is asynchronous. Observe the full budget and then keep watching
// for excess sends. Never allow the next minute's budget to rescue a slow run.
export async function sampleRateWindow(start, count, pause, now = Date.now) {
  const windowEnd = (Math.floor(start / 60_000) + 1) * 60_000;
  const deadline = Math.min(start + 30_000, windowEnd);
  let fullAt;
  for (;;) {
    const sent = count();
    const time = now();
    if (time < start || time >= windowEnd) return { ok: false, sent, reason: 'window changed' };
    if (sent > 5) return { ok: false, sent, reason: 'over budget' };
    if (sent === 5) {
      fullAt ??= time;
      if (time - fullAt >= 6000 && time <= deadline) return { ok: true, sent };
    }
    if (time >= deadline) return { ok: false, sent, reason: 'budget observation timed out' };
    await pause(Math.min(250, deadline - time));
  }
}
