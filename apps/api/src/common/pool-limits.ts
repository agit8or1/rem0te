/**
 * How many computers may wait in the unassigned pool without an operator's
 * token (0.185, §175).
 *
 * A heartbeat from an unknown RustDesk ID with any device secret it chose
 * creates a pending computer (EnrollmentService.heartbeat): that is how a
 * token-less installer arrives. Before 0.185 nothing bounded it but the
 * per-address request rate, so anyone could fill the Unassigned page with
 * convincing names, or squat the ID of a computer that was forgotten.
 *
 * The limits count only rows that arrived that way (`arrivedVia` heartbeat or
 * install_script) and are still pending in the pool. A deployment key or a
 * claim token is never limited here: it is the operator's own credential.
 * Adopting or forgetting computers frees room at once.
 *
 * Pure: no clock, no I/O.
 */
export const POOL_MAX_PENDING = 1000;
export const POOL_MAX_PENDING_PER_SOURCE = 50;

export type PoolRefusal = 'pool_full' | 'source_full';

/** Why one more token-less arrival is refused, or null when it fits. */
export function poolRefusal(pending: number, pendingFromSource: number): PoolRefusal | null {
  if (!Number.isInteger(pending) || pending < 0 || pending >= POOL_MAX_PENDING) return 'pool_full';
  if (!Number.isInteger(pendingFromSource) || pendingFromSource < 0 || pendingFromSource >= POOL_MAX_PENDING_PER_SOURCE) return 'source_full';
  return null;
}
