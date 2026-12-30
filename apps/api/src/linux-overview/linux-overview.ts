/**
 * The Linux patching overview, its report and its notices (0.277, §283,
 * §284; pm.linux-dashboard, pm.linux-compliance-report, pm.linux-notices).
 * Pure: no database, no clock but the one passed in. The service reads; this
 * decides what a row says and when a notice opens or clears.
 *
 * Unknown is counted apart everywhere and never as compliant, recent or
 * rebooted. A notice is about one subject (a rollout, a deployment, a failed
 * record, a cluster, a computer), is open until its condition clears, and is
 * emailed once when it opens; the same subject opening again reuses its row.
 */

/** A reboot required for longer than this is overdue. The directive names no number; this is said wherever it is used. */
export const REBOOT_OVERDUE_HOURS = 72;
/**
 * 0.301 (pm.linux-overdue-threshold-setting): a customer's reboot policy may
 * set its own bound (`overdueHours`), between these. With none, 72 h.
 */
export const REBOOT_OVERDUE_MIN_HOURS = 12;
export const REBOOT_OVERDUE_MAX_HOURS = 720;
/** The customer's bound: its reboot policy's overdueHours, or 72 h with no policy, none set, or one that does not read. */
export function overdueHoursOf(policy: { overdueHours?: number | null } | null | undefined): number {
  const h = policy?.overdueHours;
  return typeof h === 'number' && Number.isInteger(h) && h >= REBOOT_OVERDUE_MIN_HOURS && h <= REBOOT_OVERDUE_MAX_HOURS ? h : REBOOT_OVERDUE_HOURS;
}
/** A failed step is a notice for this long unless a later success of the same kind on the same device clears it first. */
export const STEP_FAILED_NOTICE_DAYS = 7;
/** The overview reads at most this many Linux devices; past it, it says so. */
export const OVERVIEW_MAX_DEVICES = 5000;
/** Install and download outcomes that are not success. Unknown and uncertain are never success. */
export const FAILED_TXN_STATUSES = ['failed', 'uncertain', 'unknown'] as const;

export const NOTICE_KINDS = ['rollout_halted', 'ring_halted', 'step_failed', 'backup_stale', 'reboot_overdue'] as const;
export type NoticeKind = (typeof NOTICE_KINDS)[number];
export const NOTICE_WORDS: Record<NoticeKind, string> = {
  rollout_halted: 'Proxmox VE rolling maintenance halted',
  ring_halted: 'Linux deployment paused automatically',
  step_failed: 'A Linux patching step failed',
  backup_stale: 'Proxmox VE backups not recent',
  reboot_overdue: 'Linux reboot overdue',
};

/** One condition the sweep found now: a subject that should have an open notice. */
export interface Condition { customerId: string; tenantId: string | null; kind: NoticeKind; subjectKey: string; title: string; detail: string }

/** What a sweep does with the open notices and the conditions it found: open (and send), keep, or close. */
export function reconcile(open: { kind: string; subjectKey: string; customerId: string }[], found: Condition[]): { toOpen: Condition[]; toKeep: Condition[]; toClose: { kind: string; subjectKey: string; customerId: string }[] } {
  const key = (x: { kind: string; subjectKey: string; customerId: string }) => `${x.customerId}\u0000${x.kind}\u0000${x.subjectKey}`;
  const openSet = new Set(open.map(key));
  const foundMap = new Map(found.map((c) => [key(c), c]));
  return {
    toOpen: [...foundMap.values()].filter((c) => !openSet.has(key(c))),
    toKeep: [...foundMap.values()].filter((c) => openSet.has(key(c))),
    toClose: open.filter((o) => !foundMap.has(key(o))),
  };
}

/** Whether a computer's required reboot is overdue: required, with a known start, longer than the bound. Unknown is not overdue (it is counted as unknown). */
export function rebootOverdue(inv: { rebootRequired: boolean | null; rebootRequiredSince: Date | null } | null, now: Date, hours = REBOOT_OVERDUE_HOURS): boolean {
  return !!inv && inv.rebootRequired === true && !!inv.rebootRequiredSince && now.getTime() - inv.rebootRequiredSince.getTime() > hours * 3_600_000;
}

/**
 * When a required reboot started, from the stored inventory and the new
 * scan: kept while it stays required, the scan's time when it becomes
 * required, null when it is not required or not known.
 */
export function rebootRequiredSince(before: { rebootRequired: boolean | null; rebootRequiredSince: Date | null } | null, nowRequired: boolean | null, scannedAt: Date): Date | null {
  if (nowRequired !== true) return null;
  if (before?.rebootRequired === true && before.rebootRequiredSince) return before.rebootRequiredSince;
  return scannedAt;
}

/** The report's columns, in order (the CSV header and the print view). */
export const REPORT_COLUMNS = [
  'Customer', 'Site', 'Device', 'Distribution', 'Package manager', 'Kernel running', 'Newest kernel installed', 'Last scan (UTC)', 'Scan source',
  'Compliance', 'Reasons', 'Updates', 'Security updates', 'Security not known', 'Reboot required', 'Reboot required since (UTC)', 'Proxmox VE',
] as const;

export interface ReportRow {
  customer: string; site: string | null; device: string; distribution: string | null; packageManager: string | null; kernelRunning: string | null; kernelNewest: string | null;
  lastScan: string | null; source: string | null; compliance: string; reasons: string; updates: number; securityUpdates: number; securityUnknown: number;
  rebootRequired: boolean | null; rebootRequiredSince: string | null; proxmox: string | null;
}

const COMPLIANCE_WORD: Record<string, string> = { compliant: 'Compliant', not_compliant: 'Not compliant', unknown: 'Not known (counted as not compliant)' };
export const complianceWord = (state: string) => COMPLIANCE_WORD[state] ?? 'Not known (counted as not compliant)';
const yn = (b: boolean | null) => (b === null ? 'Not known' : b ? 'Yes' : 'No');

/** One row as CSV cells. Every cell still goes through csvCell. */
export function reportCells(r: ReportRow): unknown[] {
  return [r.customer, r.site ?? '', r.device, r.distribution ?? 'Not known', r.packageManager ?? 'Not known', r.kernelRunning ?? 'Not known', r.kernelNewest ?? 'Not known',
    r.lastScan ?? 'Never', r.source ?? '', r.compliance, r.reasons, r.updates, r.securityUpdates, r.securityUnknown, yn(r.rebootRequired), r.rebootRequiredSince ?? '', r.proxmox ?? ''];
}

/** What the report says about itself: printed and in the JSON. */
export const REPORT_STATEMENT = 'Compliance counts unknown as not compliant: a device never scanned, scanned with errors, scanned too long ago, or whose security metadata or reboot state is unknown is not compliant. Linux patching has been tested in CI containers and against recorded or transcribed fixtures only; no real Linux computer, Proxmox VE node or backup server is evidence for any of it yet.';
