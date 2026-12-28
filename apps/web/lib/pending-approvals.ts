/**
 * The header's pending-approvals indicator (0.112, UX P0-4): wording only.
 * Pure: no import, no clock, no fetch. The kinds and where each is decided
 * are the API's (apps/api/src/pending-approvals/model.ts, in order);
 * unit-pending-approvals.mjs checks the two agree.
 */

export const PENDING_KINDS = ['actions', 'patch_policies', 'schedules', 'script_enable', 'script_review', 'technician_access', 'linux_packages'] as const;
export type PendingKind = (typeof PENDING_KINDS)[number];

export const PENDING_DECIDED_ON: Record<PendingKind, 'signer' | 'console'> = {
  actions: 'signer',
  patch_policies: 'signer',
  schedules: 'signer',
  script_enable: 'signer',
  script_review: 'console',
  technician_access: 'console',
  linux_packages: 'console',
};

export const PENDING_LABEL: Record<PendingKind, string> = {
  actions: 'Requested actions',
  patch_policies: 'Patch policies',
  schedules: 'Automation schedules',
  script_enable: 'Scripts proposed for use',
  script_review: 'Script versions to review',
  technician_access: 'Technician access requests',
  linux_packages: 'Linux updates requested',
};

/** Where the group's own list is, for "see all". */
export const PENDING_LIST_HREF: Record<PendingKind, string> = {
  actions: '/automation/tasks?state=approval',
  patch_policies: '/patching',
  schedules: '/automation/schedules',
  script_enable: '/automation/scripts',
  script_review: '/automation/scripts',
  technician_access: '/technician-approvals',
  linux_packages: '/patching/linux',
};

/** Said under each group, so nobody looks for an Approve button in the console that is not there. */
export function decidedOnText(kind: PendingKind): string {
  return PENDING_DECIDED_ON[kind] === 'signer'
    ? 'Approved by the approvers on the approval signer, never in this console.'
    : kind === 'script_review'
      ? 'Reviewed on the script\'s page, by someone who did not write it.'
      : kind === 'linux_packages'
        ? 'Approved or denied on Patching → Linux patching, by someone who did not request it.'
        : 'Approved or denied on Technician approvals.';
}

export interface PendingSummary {
  total: number;
  more: boolean;
  groups: { kind: PendingKind; count: number; more: boolean; items: { id: string; title: string; detail: string | null; business: { id: string; name: string | null } | null; since: string; href: string }[] }[];
}

/** The badge: a number, "99+" past 99, or nothing at zero. */
export function badgeText(s: Pick<PendingSummary, 'total' | 'more'> | null | undefined): string | null {
  if (!s || s.total <= 0) return null;
  return s.total > 99 ? '99+' : s.more ? `${s.total}+` : String(s.total);
}

/** The button's accessible name, with the count in words. */
export function indicatorLabel(s: Pick<PendingSummary, 'total' | 'more'> | null | undefined): string {
  if (!s || s.total <= 0) return 'Pending approvals: none';
  const n = s.more ? `${s.total} or more` : String(s.total);
  return `Pending approvals: ${n} waiting`;
}

/** Only kinds the indicator knows; an unknown one from a newer API is dropped, never drawn blank. */
export function knownGroups(s: PendingSummary | null | undefined): PendingSummary['groups'] {
  return (s?.groups ?? []).filter((g) => (PENDING_KINDS as readonly string[]).includes(g.kind) && g.count > 0);
}
