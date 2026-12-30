/**
 * Installation health (0.319, sec.installation-health, §331): the shapes of
 * GET /security/compliance/installation-health (installation-health.ts and
 * installation-health.service.ts in the API) and the words the pages use.
 * Display only; the server decides every status and every scope.
 */
import type { Tone } from '@/components/common/status-badge';

export type IhStatus = 'pass' | 'fail' | 'unknown' | 'not_applicable' | 'info';
export type IhSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export interface IhException { id: string; reason: string; owner: string; expiresAt: string; grantedAt: string; grantedBy: string }
export interface IhCheck {
  id: string; area: string; title: string; severity: IhSeverity; status: IhStatus; observed: string; checkedAt: string; affected: number | null;
  why: string; steps: string; verification: string; rollback: string; recheck: string; exceptable: boolean; exception: IhException | null;
}
export interface IhHostCheck {
  id: string; area: string; title: string; status: 'pass' | 'fail' | 'unknown' | 'info'; severity: IhSeverity; checkedAt: string; observed: string; steps: string | null;
  acceptance: { reason: string; owner: string | null; acceptedAt: string; expiresAt: string | null } | null;
}
export interface IhHistory { id: string; checkId: string; reason: string; owner: string | null; grantedBy: string | null; grantedAt: string; expiresAt: string; endedAt: string | null; endCause: string | null; endedBy: string | null }
export interface IhView {
  schema: string; schemaVersion: number; appVersion: string; generatedAt: string;
  scope: { kind: 'installation' | 'business'; customer: { id: string; name: string } | null };
  statement: string;
  summary: { pass: number; fail: number; unknown: number; not_applicable: number; info: number; excepted: number; failing: Record<IhSeverity, number> };
  checks: IhCheck[];
  host: { source: string; generatedAt: string; coverage: number; checks: IhHostCheck[]; error: string | null; note: string } | null;
  exceptions: IhHistory[];
  ownerCandidates?: Array<{ id: string; label: string; self: boolean }>;
  limitations: string[];
  exportedAt?: string; redacted?: boolean;
}

/** One word per status. Unknown and not applicable are different words and never green. */
export const STATUS_WORD: Record<IhStatus, string> = { pass: 'Pass', fail: 'Fail', unknown: 'Unknown', not_applicable: 'Not applicable', info: 'Information' };
export const STATUS_TONE: Record<IhStatus, Tone> = { pass: 'success', fail: 'critical', unknown: 'unknown', not_applicable: 'neutral', info: 'info' };
export const SEVERITY_WORD: Record<IhSeverity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Information' };
export const FAIL_TONE: Record<IhSeverity, Tone> = { critical: 'critical', high: 'critical', medium: 'warning', low: 'warning', info: 'info' };

export function statusTone(c: { status: IhStatus; severity: IhSeverity }): Tone {
  return c.status === 'fail' ? FAIL_TONE[c.severity] : STATUS_TONE[c.status];
}
export const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : '—');
export const ihParams = (customerId: string) => (customerId ? { customerId } : {});
