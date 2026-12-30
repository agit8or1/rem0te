/**
 * The pending-approvals indicator's closed lists (0.112, UX P0-4). Pure: no
 * imports, no clock. The web's copy of the kinds and their wording is
 * apps/web/lib/pending-approvals.ts; unit-pending-approvals.mjs checks they agree.
 */

/** In the order the indicator lists them. */
export const PENDING_KINDS = ['actions', 'patch_policies', 'schedules', 'script_enable', 'script_review', 'technician_access', 'linux_packages'] as const;
export type PendingKind = (typeof PENDING_KINDS)[number];

/** Where each kind is decided. `signer`: on the approval signer, never in the console. */
export const PENDING_DECIDED_ON: Record<PendingKind, 'signer' | 'console'> = {
  actions: 'signer',
  patch_policies: 'signer',
  schedules: 'signer',
  script_enable: 'signer',
  script_review: 'console',
  technician_access: 'console',
  // 0.301 (pm.linux-pending-indicator): a requested Linux package approval is decided on Patching → Linux patching.
  linux_packages: 'console',
};

/** Candidates counted per group before the count says "or more". */
export const PENDING_COUNT_CAP = 50;
/** Items returned per group. */
export const PENDING_ITEM_CAP = 5;

export interface PendingItem {
  id: string;
  title: string;
  detail: string | null;
  business: { id: string; name: string | null } | null;
  since: string;
  href: string;
}

export interface PendingGroup {
  kind: PendingKind;
  count: number;
  more: boolean;
  items: PendingItem[];
}
