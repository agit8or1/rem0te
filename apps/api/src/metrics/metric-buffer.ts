import { z } from 'zod';
import { HOUR_MS, sampleFromLive } from './metrics-math';

/**
 * 0.288 (agent.offline-metric-buffer, §295): samples a signed Windows agent
 * buffered while it could not reach the portal, and where they go.
 *
 * Until 0.288 a computer that was offline had a gap in its history: the
 * heartbeat's live values are stamped with the server's clock on arrival, and
 * a heartbeat that never arrived left nothing. The signed agent now keeps the
 * values of each heartbeat that failed (internal/metricbuf: bounded, oldest
 * dropped, stamped with the device's clock) and sends the oldest of them with
 * the next heartbeat that goes, as `bufferedMetrics: { sentAt, samples }`.
 *
 * The device's clock is not trusted as it stands. Every sample is moved by
 * the difference between the server's clock and the device's `sentAt` (read in
 * the same request, so a device whose clock runs ten minutes fast lands its
 * samples where they belong), and then clamped:
 *
 *   - never in the future: a sample later than now (a device whose samples
 *     run past its own `sentAt`) is placed at now, and the minimum interval
 *     then keeps at most one there;
 *   - never older than MAX_AGE_MS: those are dropped, counted, and still
 *     acknowledged, so the agent never sends them again.
 *
 * Older agents send no `bufferedMetrics`; nothing changes for them. Pure: no
 * clock, no database. MetricsService.recordBuffered moves the rows.
 */

/** At most this many samples per heartbeat (the agent's batch). */
export const MAX_BATCH = 120;
/** A buffered sample older than this, after the clock correction, is dropped. */
export const MAX_AGE_MS = 24 * HOUR_MS;
/** The device's own clock string: second precision, UTC, as internal/metricbuf writes it. */
const DEVICE_AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

const pctInt = z.number().int().min(0).max(100);
const mb = z.number().int().min(0).max(2 ** 31 - 1);
export const BufferedSample = z.object({
  at: z.string().regex(DEVICE_AT),
  cpuLoadPercent: pctInt.optional(),
  memoryTotalMb: mb.optional(),
  memoryFreeMb: mb.optional(),
  systemDiskTotalMb: mb.optional(),
  systemDiskFreeMb: mb.optional(),
}).strict();
export const BufferedMetrics = z.object({
  sentAt: z.string().regex(DEVICE_AT),
  dropped: z.number().int().min(0).max(1_000_000).optional(),
  samples: z.array(BufferedSample).max(MAX_BATCH),
}).strict();
export type BufferedMetricsInput = z.infer<typeof BufferedMetrics>;

export interface PlacedSample { at: Date; cpu: number | null; memory: number | null; disk: number | null }
export interface Placement {
  rows: PlacedSample[];
  /** The newest device `at` in the batch: the agent removes everything up to it. Null: nothing to acknowledge. */
  ack: string | null;
  tooOld: number;
  clampedFuture: number;
  empty: number;
  /** The correction applied (server minus device), in ms. */
  offsetMs: number;
}

/**
 * Where each buffered sample lands. `minIntervalMs` is the history's minimum
 * interval: of samples closer together than that, the first is kept. Rows come
 * back oldest first. Returns null for a body that does not parse (nothing is
 * acknowledged, so a newer agent's richer body is not lost to an older server).
 */
export function placeBuffered(raw: unknown, serverNowMs: number, minIntervalMs: number): Placement | null {
  const p = BufferedMetrics.safeParse(raw);
  if (!p.success) return null;
  const b = p.data;
  const sent = Date.parse(b.sentAt);
  if (!Number.isFinite(sent)) return null;
  const offsetMs = serverNowMs - sent;
  let ack: string | null = null;
  let tooOld = 0, clampedFuture = 0, empty = 0;
  const placed: PlacedSample[] = [];
  for (const s of b.samples) {
    const dev = Date.parse(s.at);
    if (!Number.isFinite(dev)) continue;
    if (ack === null || dev > Date.parse(ack)) ack = s.at;
    let at = dev + offsetMs;
    if (at > serverNowMs) { at = serverNowMs; clampedFuture++; }
    if (at < serverNowMs - MAX_AGE_MS) { tooOld++; continue; }
    const v = sampleFromLive(s);
    if (!v) { empty++; continue; }
    placed.push({ at: new Date(Math.floor(at / 1000) * 1000), ...v });
  }
  placed.sort((x, y) => x.at.getTime() - y.at.getTime());
  const rows: PlacedSample[] = [];
  for (const r of placed) {
    const last = rows[rows.length - 1];
    if (last && r.at.getTime() - last.at.getTime() < minIntervalMs) continue;
    rows.push(r);
  }
  return { rows, ack, tooOld, clampedFuture, empty, offsetMs };
}

/** Drop rows closer than `minIntervalMs` to a sample the computer already has. */
export function apartFrom(rows: PlacedSample[], existing: number[], minIntervalMs: number): PlacedSample[] {
  return rows.filter((r) => existing.every((e) => Math.abs(r.at.getTime() - e) >= minIntervalMs));
}

/** The complete hours (before `serverNowMs`'s hour) the rows fall in, oldest first. */
export function completeHoursOf(rows: PlacedSample[], serverNowMs: number): number[] {
  const current = Math.floor(serverNowMs / HOUR_MS) * HOUR_MS;
  const hs = new Set<number>();
  for (const r of rows) {
    const h = Math.floor(r.at.getTime() / HOUR_MS) * HOUR_MS;
    if (h < current) hs.add(h);
  }
  return [...hs].sort((a, b) => a - b);
}
