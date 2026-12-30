/**
 * 0.279 (§286, dm.inventory-state, dm.billing-exclusion): the words for a
 * computer's inventory state, retired reason and billing exclusion. The
 * values are the API's own (apps/api/src/common/inventory-state.ts); the state
 * is always derived by the server, never here.
 */
import type { Tone } from '@/components/common/status-badge';

export const INVENTORY_STATES = ['active', 'offline', 'stale', 'retired', 'pending'] as const;
export type InventoryState = (typeof INVENTORY_STATES)[number];

export const INVENTORY_STATE_LABEL: Record<InventoryState, string> = {
  active: 'Active', offline: 'Offline', stale: 'Stale', retired: 'Retired', pending: 'Pending enrolment',
};
export const INVENTORY_STATE_TONE: Record<InventoryState, Tone> = {
  active: 'success', offline: 'unknown', stale: 'warning', retired: 'neutral', pending: 'pending',
};
/** What each state means, for a title and the filter. `days` is the Settings threshold. */
export function inventoryStateHelp(s: InventoryState, days: number | null): string {
  const d = days ? `${days} day${days === 1 ? '' : 's'}` : 'the stale threshold';
  switch (s) {
    case 'active': return `Reachable now, and reported within ${d}.`;
    case 'offline': return `Not reachable now, but reported within ${d}.`;
    case 'stale': return `No report from the agent for more than ${d}. Stale is not offline: offline is right now, stale is for days.`;
    case 'retired': return 'Archived. Its history is kept and it is still listed under Archived.';
    case 'pending': return 'Waiting for enrolment or for a customer.';
  }
}

export const RETIRED_REASONS = ['archived', 'decommissioned', 'replaced', 'agent_removed'] as const;
export type RetiredReason = (typeof RETIRED_REASONS)[number];
export const RETIRED_REASON_LABEL: Record<RetiredReason, string> = {
  archived: 'Archived', decommissioned: 'Decommissioned', replaced: 'Replaced by another device', agent_removed: 'Agent removed',
};

export const BILLING_EXCLUSIONS = ['none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'] as const;
export type BillingExclusion = (typeof BILLING_EXCLUSIONS)[number];
export const BILLING_EXCLUSION_LABEL: Record<BillingExclusion, string> = {
  none: 'Not excluded', lab: 'Lab or test device', spare: 'Spare', customer_owned_unmanaged: 'Customer owned, not managed', other: 'Other',
};
export const BILLING_EXCLUSION_NOTE_MAX = 200;
