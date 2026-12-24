/**
 * Words and tones for the Linux patching overview (0.277, §283, §284). Pure:
 * no import at run time. Unknown is said in words, never shown as fine.
 */

export type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export const NOTICE_KIND: Record<string, { label: string; tone: ToneName }> = {
  rollout_halted: { label: 'Proxmox maintenance halted', tone: 'critical' },
  ring_halted: { label: 'Linux deployment paused automatically', tone: 'warning' },
  step_failed: { label: 'A step failed', tone: 'critical' },
  backup_stale: { label: 'Backups not recent', tone: 'warning' },
  reboot_overdue: { label: 'Reboot overdue', tone: 'warning' },
};
export function noticeKind(k: string): { label: string; tone: ToneName } {
  return NOTICE_KIND[k] ?? { label: 'Notice', tone: 'unknown' };
}

/** How a notice was sent, from the server's own result: never "sent" when nothing went out. */
export function notifiedWord(n: { notifiedAt: string | null; sent: number; failed: number; recipients: number; status: string | null }): string {
  if (!n.notifiedAt) return 'Not sent yet';
  if (n.status === 'no_recipients') return 'No confirmed email recipient for this customer: nobody was told';
  if (n.status === 'contained') return 'Held by a notifications containment pause';
  if (n.sent > 0 && n.failed === 0) return `Emailed to ${n.sent} recipient${n.sent === 1 ? '' : 's'}`;
  if (n.sent > 0) return `Emailed to ${n.sent}; ${n.failed} could not be sent`;
  return `Not delivered (${n.status ?? 'unknown'})`;
}

/** The date a calendar entry starts on, in its own zone (from "Sat 2026-12-26 22:00 Zone"), or the UTC date. */
export function dayOf(e: { startLocal: string; start: string }): string {
  return /\d{4}-\d{2}-\d{2}/.exec(e.startLocal)?.[0] ?? e.start.slice(0, 10);
}

export const PHASE_TONE: Record<string, ToneName> = { scan: 'info', download: 'info', install: 'pending', reboot: 'warning' };
