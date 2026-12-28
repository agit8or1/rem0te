/**
 * Words for the Linux management worker's package actions (0.259, §261,
 * pm.linux-package-actions). Pure: no import at run time. Progress is always
 * the server's status in words, never a percentage.
 */
import type { ToneName } from './linux-updates';

export const TXN_KIND_WORDS: Record<string, string> = {
  scan: 'Scan',
  refresh: 'Repository refresh',
  preview: 'Preview',
  verify: 'Verification',
  download: 'Download',
  install: 'Installation',
};

export const TXN_STATUS: Record<string, { tone: ToneName; label: string }> = {
  requested: { tone: 'pending', label: 'Requested' },
  awaiting_approval: { tone: 'pending', label: 'Awaiting approval' },
  approved: { tone: 'info', label: 'Approved, waiting for the device' },
  running: { tone: 'info', label: 'Running on the device' },
  succeeded: { tone: 'success', label: 'Succeeded' },
  failed: { tone: 'critical', label: 'Failed' },
  refused: { tone: 'warning', label: 'Refused by the device' },
  uncertain: { tone: 'unknown', label: 'Outcome uncertain' },
  not_executed: { tone: 'neutral', label: 'Not run' },
  unknown: { tone: 'unknown', label: 'No result by its deadline' },
  canceled: { tone: 'neutral', label: 'Canceled' },
  rejected: { tone: 'neutral', label: 'Rejected by an approver' },
  expired: { tone: 'neutral', label: 'Expired before it ran' },
};

export function txnStatus(s: string | null | undefined): { tone: ToneName; label: string } {
  return (s && TXN_STATUS[s]) || { tone: 'unknown', label: 'Status not known' };
}

const FINAL = new Set(['succeeded', 'failed', 'refused', 'uncertain', 'not_executed', 'unknown', 'canceled', 'rejected', 'expired']);
/** Whether a transaction will not change again (the console stops polling only when every one is final). */
export function txnFinal(s: string | null | undefined): boolean { return !!s && FINAL.has(s); }

export const REASON_WORDS: Record<string, string> = {
  transaction_changed: 'The transaction changed since it was approved: nothing was installed. Preview it again; the new transaction needs a new approval.',
  pm_locked: 'Another program held the package manager\'s lock for longer than the worker waits. Nothing was deleted or stopped; nothing was installed.',
  pm_lock_unknown: 'The package manager\'s lock state could not be read, so nothing was installed.',
  insufficient_disk: 'Not enough free disk space for this transaction; nothing was installed.',
  insufficient_inodes: 'Not enough free inodes for this transaction; nothing was installed.',
  disk_unknown: 'Free disk space could not be read, so nothing was installed.',
  pm_db_unhealthy: 'The package database reports unfinished or broken packages; nothing was installed. See the recovery procedure.',
  competing_updater_active: 'Another automatic updater was running; nothing was installed.',
  manifest_invalid: 'The approved transaction did not verify on the device; nothing was installed.',
  manifest_wrong_device: 'The approved transaction names another device; nothing was installed.',
  simulation_failed: 'The package manager could not resolve the transaction.',
  simulation_removes_packages: 'The transaction would remove packages, which is never allowed.',
  simulation_unexpected_op: 'The transaction would do something other than upgrade packages and add dependencies.',
  candidate_changed: 'The device now offers a different version than the one approved. Scan and approve again.',
  not_supported_by_package_manager: 'This package manager does not support that.',
  package_manager_failed: 'The package manager reported a failure.',
  verification_failed: 'The package database does not show every approved version installed.',
  verification_unknown: 'The package database could not be read afterwards, so the result is not known.',
  result_signature_invalid: 'The device\'s signature does not match this result, so it is not trusted. Verify the device.',
  result_digest_missing: 'The device\'s signed result does not cover its package list (an agent before 0.300), so it is not trusted. Update the agent and verify.',
  interrupted: 'The worker stopped while this was running. It is never run again by itself; follow the recovery procedure.',
  refresh_failed: 'At least one repository could not be refreshed.',
  scan_post_failed: 'The device scanned, but the server did not accept its signed scan.',
  no_package_manager: 'No supported package manager was found on the device.',
  pm_db_unreadable: 'The package database could not be read.',
};

export function reasonWords(code: string | null | undefined): string | null {
  if (!code) return null;
  return REASON_WORDS[code] ?? code.replace(/_/g, ' ');
}

/** docs/linux-updates.md#recovery-apt → /docs/linux-updates#recovery-apt (the in-app docs). Anything else is not linked. */
export function procedureHref(p: string | null | undefined): string | null {
  const m = /^docs\/([a-z0-9-]+)\.md(#[a-z0-9-]+)?$/.exec(p ?? '');
  return m ? `/docs/${m[1]}${m[2] ?? ''}` : null;
}

/** A bandwidth limit as typed: empty is unlimited (null); otherwise a whole number of KB/s, 0..1,000,000. undefined means not valid. */
export function parseBandwidth(s: string): number | null | undefined {
  const t = s.trim();
  if (!t) return null;
  if (!/^[0-9]{1,7}$/.test(t)) return undefined;
  const n = Number(t);
  return n <= 1_000_000 ? n : undefined;
}
