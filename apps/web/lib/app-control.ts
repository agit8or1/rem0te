/**
 * Application control (0.269, §272): the shapes the console reads from
 * GET /endpoints/:id/application-control and GET /security/application-control,
 * and their words. Display only: every state here is the server's
 * (apps/api/src/app-control/app-control.ts); nothing is decided in the browser.
 */
import type { Tone } from '@/components/common/status-badge';

export type ManagedBy = 'rem0te' | 'changed' | 'domain_gpo' | 'mdm' | 'other_manager' | 'local' | 'none' | 'not_read_since' | 'unknown';
export type Readiness = 'no_rule_set' | 'managed_elsewhere' | 'unknown' | 'not_applied' | 'outdated' | 'auditing' | 'needs_events' | 'needs_review' | 'ready' | 'enforced';
export type CollectionMode = 'enforced' | 'audit' | 'not_configured' | 'unknown';
export type Summary = 'audit' | 'enforced' | 'partly_enforced' | 'not_configured' | 'unknown';

export interface DeviceState {
  read: boolean; readAt: number | null; managedBy: ManagedBy; managedWords: string;
  service: { status: string | null; startType: string | null; running: boolean | null };
  collections: { type: string; mode: CollectionMode; rules: number | null; rem0teRules: number | null }[];
  summary: Summary;
}
export interface ReadinessView {
  state: Readiness; words: string; auditEndsAt: string | null; auditFrom: { jobId: string; at: string } | null;
  review: { id: string; createdAt: number | string; note: string; wouldBlock: number } | null; enforced: string[];
}
export interface EventView {
  key: string; eventId: number; kind: 'would_block' | 'blocked'; collection: string | null;
  filePath: string | null; fileName: string | null; publisher: string | null; product: string | null; binary: string | null; version: string | null;
  fileHash: string | null; count: number; firstAt: string | null; lastAt: string | null; canBecome: ('publisher' | 'hash')[]; coveredBy: string | null;
}
export interface Availability { offered: boolean; possible: boolean; reason: string | null; fix: string | null; approval: 'direct' | 'signed' | null }
export interface AppControlJob {
  jobId: string; action: 'apply' | 'enforce'; jobStatus: string; status: string; outcome: string | null; reason: string | null;
  detail: string | null; explanation: string | null; at: string; reconciledAt: string | null;
}
export interface DeviceAppControl {
  offered: boolean;
  customerId?: string;
  canConfigure?: boolean;
  state?: DeviceState;
  readAt?: string | null;
  stale?: boolean;
  ruleSet?: { present: boolean; collections: string[]; auditDays: number | null; revision: number | null; sha256: string | null; ruleCount: number | null; problem: string | null } | null;
  applied?: { jobId: string; at: string; action: 'apply' | 'enforce'; policySha256: string; auditedSha256: string; enforce: string[]; current: boolean } | null;
  readiness?: ReadinessView;
  wouldBlock?: { events: number; groups: number };
  events?: EventView[] | null;
  eventsCapped?: boolean | null;
  reviews?: { id: string; createdAt: string; note: string; wouldBlock: number; reviewedById: string }[];
  apply?: Availability;
  enforce?: Availability;
  rollback?: { jobId: string; auditedSha256: string; enforce: string[] } | null;
  action?: { apply: { title: string; warnings: string[]; acknowledge: string }; enforce: { title: string; warnings: string[]; acknowledge: string; destructive: string } };
  unproven?: string;
  jobs?: AppControlJob[];
}

export const COLLECTION_LABEL: Record<string, string> = {
  Exe: 'Programs', Msi: 'Windows Installer files', Script: 'Scripts', Dll: 'DLLs', Appx: 'Packaged apps',
};
export const MANAGED_LABEL: Record<ManagedBy, { tone: Tone; label: string }> = {
  rem0te: { tone: 'success', label: 'Set by Rem0te' },
  changed: { tone: 'warning', label: 'Changed since Rem0te set it' },
  domain_gpo: { tone: 'neutral', label: 'Domain Group Policy' },
  mdm: { tone: 'neutral', label: 'MDM' },
  other_manager: { tone: 'warning', label: 'Another manager' },
  local: { tone: 'warning', label: 'Set at the device' },
  none: { tone: 'neutral', label: 'Not set' },
  not_read_since: { tone: 'pending', label: 'Not read since the change' },
  unknown: { tone: 'unknown', label: 'Unknown' },
};
export const SUMMARY_LABEL: Record<Summary, { tone: Tone; label: string }> = {
  audit: { tone: 'info', label: 'Audit only' },
  enforced: { tone: 'success', label: 'Enforced' },
  partly_enforced: { tone: 'warning', label: 'Partly enforced' },
  not_configured: { tone: 'neutral', label: 'Not configured' },
  unknown: { tone: 'unknown', label: 'Unknown' },
};
export const MODE_LABEL: Record<CollectionMode, string> = { enforced: 'Enforced', audit: 'Audit only', not_configured: 'Not configured', unknown: 'Unknown' };
export const READINESS_LABEL: Record<Readiness, { tone: Tone; label: string }> = {
  no_rule_set: { tone: 'neutral', label: 'No rule set' },
  managed_elsewhere: { tone: 'neutral', label: 'Managed elsewhere' },
  unknown: { tone: 'unknown', label: 'Unknown, not ready' },
  not_applied: { tone: 'neutral', label: 'Not applied' },
  outdated: { tone: 'warning', label: 'Earlier rule set' },
  auditing: { tone: 'info', label: 'Auditing' },
  needs_events: { tone: 'pending', label: 'Collect events' },
  needs_review: { tone: 'pending', label: 'Review needed' },
  ready: { tone: 'success', label: 'Ready to enforce' },
  enforced: { tone: 'success', label: 'Enforced' },
};

/** What a request did, in words. "Applied" only when the device read the policy back as applied. */
export function jobWords(j: AppControlJob): { tone: Tone; label: string; text: string } {
  const said = j.detail ?? j.explanation ?? j.reason ?? '';
  const what = j.action === 'enforce' ? 'Enforced' : 'Applied (audit only)';
  if (j.outcome === 'succeeded') return { tone: 'success', label: what, text: said || 'The device read the policy back as applied.' };
  if (j.status === 'UNKNOWN') return { tone: 'unknown', label: 'Outcome unknown', text: said || 'No result from the device.' };
  if (j.status === 'REFUSED_BY_ENDPOINT') return { tone: 'critical', label: 'Refused by the device', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? (j.explanation ? '' : 'The device refused; nothing was applied.')}` };
  if (j.status === 'FAILED') return { tone: 'critical', label: 'Not applied', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? ''}` || 'The device reported a failure.' };
  if (j.status === 'NOT_EXECUTED') return { tone: 'neutral', label: 'Not run', text: said || 'The device did not run it.' };
  if (j.status === 'CANCELED') return { tone: 'neutral', label: 'Canceled', text: said || 'Canceled before it reached the device.' };
  if (j.jobStatus === 'AWAITING_APPROVAL') return { tone: 'pending', label: 'Awaiting approval', text: 'Two approvers sign it on the approval signer before it is handed to the device.' };
  return { tone: 'pending', label: 'Waiting for the device', text: 'Approved; handed to the device at its next check-in.' };
}

export const OPEN_JOB = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'];
export const DONE_TARGET = ['SUCCEEDED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'CANCELED'];

export function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** An event's file in words: the signer's product and binary, or the file's name. */
export function eventWhat(e: Pick<EventView, 'binary' | 'product' | 'version' | 'fileName' | 'filePath'>): string {
  if (e.binary && e.product) return `${e.binary} (${e.product}${e.version ? ` ${e.version}` : ''})`;
  return e.fileName ?? e.filePath ?? 'Unknown file';
}
