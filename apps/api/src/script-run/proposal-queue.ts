/**
 * 0.206 (sec.script-proposal-queue, §200): the automatic proposal queue's
 * numbers and its retry rule. Pure: no Nest, no Prisma, so
 * unit-script-run.mjs loads it from dist.
 *
 * Before 0.206 the sweep read the first 200 approved versions without an
 * allowlist entry in script order, including superseded ones (skipped in
 * memory) and ones the signer had refused (an in-memory backoff), so 200 of
 * those ahead of an eligible version starved it for good; a restart forgot
 * every backoff; and a proposal the signer stored whose answer was lost was
 * proposed again under a new id. Now eligibility is decided in the database
 * (ScriptRunService.proposalCandidates), the sweep walks the eligible
 * versions from a persistent cursor, and each version's proposal is a row
 * (ScriptProposalState) with its allowlist id, its exact bytes, a lease, its
 * attempts, its next attempt and its last error.
 */

/** Eligible versions sent per pass (every 60 s). */
export const PROPOSE_BATCH = 50;
/** Live entries of deleted scripts revoked per pass. */
export const REVOKE_BATCH = 50;
/** Attempts before a proposal is given up (FAILED, audited, shown, and resettable by proposing it by hand). */
export const PROPOSE_MAX_ATTEMPTS = 8;
/** How long one instance holds a version while it proposes it. */
export const PROPOSE_LEASE_MS = 2 * 60_000;
export const PROPOSE_BACKOFF_BASE_MS = 60_000;
export const PROPOSE_BACKOFF_MAX_MS = 6 * 3600_000;

/** The wait after the n-th failed attempt: 1, 2, 4 … minutes, at most 6 hours. */
export function proposeBackoffMs(attempts: number): number {
  const n = Math.max(1, Math.floor(attempts));
  return Math.min(PROPOSE_BACKOFF_MAX_MS, PROPOSE_BACKOFF_BASE_MS * 2 ** (n - 1));
}

/**
 * The signer's refusals that asking again cannot change: the content was
 * revoked, the proposal is malformed or names no independent review, or the
 * id belongs to other bytes, or (0.213, §208) the review attestation it
 * carries does not verify or was used already. These give up at once
 * instead of retrying.
 */
export const PERMANENT_REFUSALS = ['script_revoked', 'invalid_script', 'hash_mismatch', 'script_id_reused', 'independent_review_required', 'review_attestation_invalid', 'review_attestation_replayed'] as const;

export function proposalOutcome(attempts: number, signerCode: string | null): { status: 'PENDING' | 'FAILED'; retryInMs: number | null } {
  if ((signerCode && (PERMANENT_REFUSALS as readonly string[]).includes(signerCode)) || attempts >= PROPOSE_MAX_ATTEMPTS) return { status: 'FAILED', retryInMs: null };
  return { status: 'PENDING', retryInMs: proposeBackoffMs(attempts) };
}

/** Where a fair walk goes next: after the last id it handled, or from the start once it has passed the end. */
export function nextCursor(handled: string[]): string {
  return handled.length ? handled[handled.length - 1] : '';
}
