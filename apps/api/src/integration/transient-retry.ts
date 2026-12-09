/**
 * How long a ticket analysis job keeps retrying a peer that is briefly gone
 * (0.154, cs.ticket-analysis; ClientSt0r's request R11,
 * INTEGRATION_COORDINATION.md §9A).
 *
 * Before 0.154 a model run gave up after three transient failures, about 13
 * seconds of backoff. ClientSt0r's two-application run (its scenario s5)
 * restarted ClientSt0r while a job was queued, the restart took longer than
 * that, and every job queued during it ended `ALL_PROFILES_FAILED`. Now a
 * transient failure (the gateway unreachable, or a 429 or 5xx answer) is
 * retried with the same backoff, doubling from 2 s and capped at 60 s, until
 * the earliest of:
 *
 *   - the job's own `expires_at` (the peer chose it, at most 24 hours);
 *   - the retry window, 30 minutes from the job's creation by default
 *     (`INTEGRATION_TRANSIENT_RETRY_MS`, clamped to 0 – 6 hours);
 *   - `TRANSIENT_MAX_ATTEMPTS` claims of the job.
 *
 * A permanent failure (a refusal, a bad signature, a mismatched echo) is
 * never retried, exactly as before. Nothing on the wire changes.
 *
 * Pure: no imports, no clock (the time is passed in), no environment read
 * except the one it is handed.
 */

export const TRANSIENT_BACKOFF_BASE_MS = 2_000;
export const TRANSIENT_BACKOFF_CAP_MS = 60_000;
export const TRANSIENT_MAX_ATTEMPTS = 400;
export const TRANSIENT_WINDOW_DEFAULT_MS = 30 * 60_000;
export const TRANSIENT_WINDOW_MAX_MS = 6 * 3_600_000;

/** The retry window from the environment: a whole number of milliseconds, 0 – 6 hours, else the default. */
export function transientWindowMs(env: Record<string, string | undefined>): number {
  const raw = env.INTEGRATION_TRANSIENT_RETRY_MS;
  if (raw === undefined || !/^\d{1,9}$/.test(raw)) return TRANSIENT_WINDOW_DEFAULT_MS;
  return Math.min(Number(raw), TRANSIENT_WINDOW_MAX_MS);
}

/** The wait before the next claim, after `attempts` claims so far. */
export function transientBackoffMs(attempts: number): number {
  const n = Math.max(0, Math.min(30, Math.floor(attempts)));
  return Math.min(TRANSIENT_BACKOFF_CAP_MS, TRANSIENT_BACKOFF_BASE_MS * 2 ** n);
}

export type TransientDecision =
  | { retry: true; at: number }
  | { retry: false; reason: 'expires' | 'window' | 'attempts' };

/**
 * Whether a job whose run just failed transiently is claimed again, and when.
 * `attempts` is how many times the job has been claimed, this claim included.
 * The next claim must fall strictly before both the job's expiry and the end
 * of the window; otherwise the run fails now, with the code it failed with.
 */
export function transientRetry(p: { attempts: number; createdAt: number; expiresAt: number; now: number; windowMs: number }): TransientDecision {
  if (p.attempts >= TRANSIENT_MAX_ATTEMPTS) return { retry: false, reason: 'attempts' };
  const at = p.now + transientBackoffMs(p.attempts);
  if (at >= p.expiresAt) return { retry: false, reason: 'expires' };
  if (at >= p.createdAt + p.windowMs) return { retry: false, reason: 'window' };
  return { retry: true, at };
}
