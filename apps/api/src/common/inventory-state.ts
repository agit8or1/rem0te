import { connectivityOf, HEARTBEAT_STALE_MS } from './connectivity';

/**
 * 0.279 (dm.inventory-state, §286): a computer's inventory state, derived in
 * this one place. Nothing stores it; the device page, the device list and its
 * filter read it from here, and reports/fleet-sql.ts `inventoryStateSql` is
 * the same rule in SQL, proved equal by e2e-fleet-aggregates.mjs (as §142
 * does for connectivity).
 *
 *   retired  archived (status ARCHIVED), whatever else is true; its reason
 *            and time are Endpoint.retiredReason / retiredAt
 *   pending  still waiting for enrolment or a business (PENDING_ENROLLMENT)
 *   stale    no heartbeat for the stale threshold (Settings, default 14 days;
 *            a computer that never sent one counts from when it was created)
 *   offline  not reachable now (connectivityOf: 'offline'), inside the
 *            stale threshold
 *   active   reachable now (connectivityOf: 'online' or 'agent_silent'),
 *            inside the stale threshold
 *
 * Stale is not offline. Offline is "not reachable right now" (minutes, the
 * stale sweep's HEARTBEAT_STALE_MS, common/connectivity.ts); stale is "has
 * not reported for days". A computer RustDesk still reaches whose agent has
 * been silent for three weeks is stale, not active; one switched off over a
 * weekend is offline, not stale. The threshold can never be shorter than the
 * heartbeat window: it is whole days, at least one (CHECK in migration 0226).
 *
 * `EndpointStatus.OFFLINE` is a dead value nothing writes (CLAUDE.md); it is
 * treated as ACTIVE is, by connectivity and the threshold.
 *
 * This is a fact about the computer, not a billing decision: ClientSt0r owns
 * eligibility, pricing and invoices. A billing exclusion (lab, spare, …) is a
 * separate field and never changes the state.
 */
export const INVENTORY_STATES = ['active', 'offline', 'stale', 'retired', 'pending'] as const;
export type InventoryState = (typeof INVENTORY_STATES)[number];

/** Why a computer was retired (Endpoint.retiredReason, CHECK in migration 0226). */
export const RETIRED_REASONS = ['archived', 'decommissioned', 'replaced', 'agent_removed'] as const;
export type RetiredReason = (typeof RETIRED_REASONS)[number];

/** Settings → inventory stale threshold, in whole days (PlatformSettings.inventoryStaleDays). */
export const INVENTORY_STALE_DAYS_DEFAULT = 14;
export const INVENTORY_STALE_DAYS_MIN = 1;
export const INVENTORY_STALE_DAYS_MAX = 3650;
const DAY_MS = 86_400_000;

/** A whole number of days the threshold may be; anything else is refused, never clamped into a different meaning. */
export function validStaleDays(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= INVENTORY_STALE_DAYS_MIN && v <= INVENTORY_STALE_DAYS_MAX;
}

/**
 * The threshold in milliseconds. A stored value that is not valid (it cannot
 * be: the CHECK) reads as the default; it is never shorter than the heartbeat
 * window.
 */
export function inventoryStaleMs(days: number | null | undefined): number {
  const d = validStaleDays(days) ? days : INVENTORY_STALE_DAYS_DEFAULT;
  return Math.max(d * DAY_MS, HEARTBEAT_STALE_MS);
}

export interface InventoryFacts {
  status: string;
  isOnline: boolean;
  lastSeenAt: Date | string | null | undefined;
  createdAt: Date | string;
}

/**
 * The state. `staleMs` is inventoryStaleMs(the setting). A heartbeat exactly
 * at the cutoff is current (as heartbeatCutoff: at or after it is current).
 */
export function inventoryStateOf(e: InventoryFacts, staleMs: number, now: number = Date.now()): InventoryState {
  if (e.status === 'ARCHIVED') return 'retired';
  if (e.status === 'PENDING_ENROLLMENT') return 'pending';
  const ref = e.lastSeenAt ? new Date(e.lastSeenAt).getTime() : new Date(e.createdAt).getTime();
  if (!Number.isFinite(ref) || ref < now - staleMs) return 'stale';
  return connectivityOf(e.isOnline, e.lastSeenAt, now) === 'offline' ? 'offline' : 'active';
}

/** The retired reason to show: the stored one, or 'archived' for a computer archived before 0.279 recorded reasons. */
export function retiredReasonOf(e: { status: string; retiredReason?: string | null }): RetiredReason | null {
  if (e.status !== 'ARCHIVED') return null;
  return (RETIRED_REASONS as readonly string[]).includes(e.retiredReason ?? '') ? (e.retiredReason as RetiredReason) : 'archived';
}

// ── Billing exclusion (dm.billing-exclusion) ─────────────────────────────────

/** Closed values (CHECK in migration 0226). `none` = not excluded. */
export const BILLING_EXCLUSIONS = ['none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'] as const;
export type BillingExclusion = (typeof BILLING_EXCLUSIONS)[number];
export const BILLING_EXCLUSION_NOTE_MAX = 200;

export function isBillingExclusion(v: unknown): v is BillingExclusion {
  return typeof v === 'string' && (BILLING_EXCLUSIONS as readonly string[]).includes(v);
}
