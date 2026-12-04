/**
 * Security finding exceptions, in words (0.124, sec.exceptions, §117). Pure:
 * no import, no fetch, no clock (`now` is passed in). Whether an exception
 * holds is the server's decision (apps/api/src/security-center/exceptions.ts);
 * nothing here decides it, and an excepted finding is always shown with its
 * real status beside the badge, never as passing.
 */

export type ScopeKind = 'endpoint' | 'group' | 'customer';
export type EndReason = 'revoked' | 'expired' | 'evidence_changed';
export type ExceptionState = 'active' | 'expired' | 'ended';

/** What a finding carries when an exception holds on it: never the reason. */
export interface HeldException { id: string; scopeKind: ScopeKind; expiresAt: string }

export interface ExceptionRow {
  id: string; controlId: string; title: string; scopeKind: ScopeKind;
  endpointId: string | null; groupId: string | null; customerId: string;
  reason: string; expiresAt: string; createdAt: string; createdById: string;
  endedAt: string | null; endReason: EndReason | null; state: ExceptionState; canRevoke: boolean;
  target: { kind: ScopeKind; id: string | null; name: string };
  customer: { id: string; name: string };
  createdBy: string | null; endedBy: string | null;
}
export interface ExceptionsPage { state: 'active' | 'ended' | 'all'; page: number; pageSize: number; total: number; canConfigure: boolean; exceptions: ExceptionRow[] }

/** The expiry choices offered: 90 days first (the default), a year at most. */
export const EXPIRY_CHOICES: ReadonlyArray<readonly [number, string]> = [[90, '90 days'], [30, '30 days'], [180, '180 days'], [365, '1 year (the most)']];
export const DEFAULT_EXPIRY_DAYS = 90;
export const REASON_MIN = 3;
export const REASON_MAX = 500;

export const SCOPE_LABEL: Readonly<Record<ScopeKind, string>> = { endpoint: 'This device', group: 'A device group', customer: 'The whole customer' };
export const END_LABEL: Readonly<Record<EndReason, string>> = { revoked: 'Ended early', expired: 'Expired', evidence_changed: 'Evidence changed' };
export const STATE_LABEL: Readonly<Record<ExceptionState, string>> = { active: 'Active', expired: 'Expired', ended: 'Ended' };

/** "4 Mar 2027", in UTC, so it reads the same wherever it is opened. */
export function shortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const m = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()];
  return `${d.getUTCDate()} ${m} ${d.getUTCFullYear()}`;
}

/** The badge beside an excepted finding's real status: a word, never colour alone. */
export function exceptedLabel(e: Pick<HeldException, 'expiresAt'>): string {
  return `Excepted until ${shortDate(e.expiresAt)}`;
}

/** A reason the server will take: 3–500 characters once trimmed. */
export function reasonOk(reason: string): boolean {
  const n = reason.trim().length;
  return n >= REASON_MIN && n <= REASON_MAX;
}

/** An exception's state on the list, with why it ended. */
export function stateText(e: Pick<ExceptionRow, 'state' | 'endReason'>): string {
  if (e.state === 'ended' && e.endReason) return END_LABEL[e.endReason];
  return STATE_LABEL[e.state];
}
