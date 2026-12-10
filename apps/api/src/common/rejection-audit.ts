/**
 * Refused device and tray authentications, aggregated (0.185, §175).
 *
 * Every refused heartbeat, device report or tray request used to write one
 * sealed ENDPOINT_HEARTBEAT_REJECTED row, carrying a RustDesk ID the caller
 * chose. The audit chain is append-only, so an unauthenticated caller could
 * grow it by one row per request, bounded only by the per-address rate limit.
 *
 * Now a refusal is recorded at most once per window per (computer, reason) —
 * or per reason alone when the ID matches no computer, because then the ID is
 * the caller's to vary — and the next row carries how many were not written
 * (`suppressed`). The first refusal in a window is always written, so a
 * computer whose secret stopped matching still shows at once.
 *
 * Pure: no clock (every call takes `now`), no I/O. The map is bounded; when it
 * is full the oldest windows go first, which can only make a row more likely.
 */
export const REJECTION_WINDOW_MS = 60_000;
export const REJECTION_MAX_KEYS = 10_000;

export interface RejectionVerdict { write: boolean; suppressed: number }

export class RejectionGate {
  private readonly windows = new Map<string, { startedAt: number; suppressed: number }>();

  constructor(private readonly windowMs = REJECTION_WINDOW_MS, private readonly maxKeys = REJECTION_MAX_KEYS) {}

  /** The key a refusal is counted under. */
  static keyOf(endpointId: string | null | undefined, reason: string): string {
    return endpointId ? `ep:${endpointId}:${reason}` : `unknown:${reason}`;
  }

  /**
   * Whether to write this refusal's row, and how many earlier refusals under
   * the same key went unwritten (to put on that row).
   */
  admit(key: string, now: number): RejectionVerdict {
    const w = this.windows.get(key);
    if (w && now - w.startedAt < this.windowMs && now >= w.startedAt) {
      w.suppressed += 1;
      return { write: false, suppressed: 0 };
    }
    const suppressed = w?.suppressed ?? 0;
    this.windows.delete(key);
    if (this.windows.size >= this.maxKeys) {
      const oldest = this.windows.keys().next().value;
      if (oldest !== undefined) this.windows.delete(oldest);
    }
    this.windows.set(key, { startedAt: now, suppressed: 0 });
    return { write: true, suppressed };
  }

  get size(): number { return this.windows.size; }
}
