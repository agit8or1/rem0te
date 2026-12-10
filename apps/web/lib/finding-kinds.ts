/**
 * What kind of result a security finding is, in words, with its evidence time
 * (0.170, §160; docs/security-findings.md). Every findings view (the device's
 * Security tab and the Center's Security findings) draws these lines from the
 * fields the server sent; nothing here decides a status.
 *
 *   not_checked  never reported: no evidence at all;
 *   stale        older than its control's freshness limit: counted as
 *                unknown, never as what it once said, with when it was
 *                checked and when it stopped counting;
 *   unknown      the evidence could not decide it, with when it was read;
 *   excepted     a failure whose risk someone accepted until a date: it keeps
 *                its real status (Fail) and is never counted as passing;
 *   external     another authority manages the setting, with when that was
 *                read: Rem0te reports, it changes nothing;
 *   partial      a count that leaves members out, and what it leaves out;
 *   provider     the antivirus product the control reads, by name.
 *
 * Pure: no import, no fetch, no clock. Dates are formatted by the caller's
 * `when` (an ISO string in, words out), so a test needs no clock either.
 */
export type FindingKind = 'not_checked' | 'stale' | 'unknown' | 'excepted' | 'external' | 'partial' | 'provider';
export type AuthorityName = 'none' | 'group_policy' | 'mdm' | 'configmgr' | 'defender_portal' | 'unknown';

export interface KindInput {
  /** The status the server says counts now (stale reads as unknown). */
  status: 'pass' | 'fail' | 'unknown' | 'not_applicable';
  stale: boolean;
  /** What the device last said, and when. Absent: never reported. */
  stored?: { status: string; checkedAt: string } | null;
  staleAt?: string | null;
  exception?: { scopeKind: 'endpoint' | 'group' | 'customer'; expiresAt: string } | null;
  authority?: AuthorityName | null;
  authorityCheckedAt?: string | null;
  provider?: string | null;
  partial?: string | null;
}
export interface KindLine { kind: FindingKind; label: string; text: string }

export const AUTHORITY_NAME: Readonly<Record<Exclude<AuthorityName, 'none' | 'unknown'>, string>> = {
  group_policy: 'Group Policy', mdm: 'an MDM (Intune or another)', configmgr: 'Configuration Manager', defender_portal: 'the Microsoft Defender portal',
};
const SCOPE_WORDS = { endpoint: 'this device', group: 'a device group', customer: 'the whole customer' } as const;
const STORED_WORDS: Readonly<Record<string, string>> = { pass: 'pass', fail: 'fail', unknown: 'unknown', not_applicable: 'not applicable' };

export function findingKinds(f: KindInput, when: (iso: string) => string): KindLine[] {
  const out: KindLine[] = [];
  if (f.provider) out.push({ kind: 'provider', label: f.provider, text: `Read from ${f.provider}.` });
  if (!f.stored) {
    out.push({ kind: 'not_checked', label: 'Not checked', text: 'The device has never reported this. It counts as unknown, never as passing.' });
  } else if (f.stale) {
    out.push({
      kind: 'stale', label: 'Stale',
      text: `Checked ${when(f.stored.checkedAt)}${f.staleAt ? `, too old to count since ${when(f.staleAt)}` : ', too old to count'}. It said ${STORED_WORDS[f.stored.status] ?? f.stored.status} then; it counts as unknown now.`,
    });
  } else if (f.status === 'unknown') {
    out.push({ kind: 'unknown', label: 'Unknown', text: `The device's evidence could not decide it (read ${when(f.stored.checkedAt)}). Unknown is never passing.` });
  }
  if (f.exception) {
    out.push({
      kind: 'excepted', label: `Excepted until ${when(f.exception.expiresAt)}`,
      text: `An exception for ${SCOPE_WORDS[f.exception.scopeKind]} holds until ${when(f.exception.expiresAt)}. The finding keeps its real status (Fail) and is counted apart, never as passing.`,
    });
  }
  if (f.authority && f.authority !== 'none' && f.authority !== 'unknown') {
    const who = AUTHORITY_NAME[f.authority];
    out.push({
      kind: 'external', label: `Managed by ${who.replace(/^an? /, '')}`,
      text: `${who[0].toUpperCase()}${who.slice(1)} manages this setting${f.authorityCheckedAt ? ` (read ${when(f.authorityCheckedAt)})` : ''}. Rem0te reports it and changes nothing.`,
    });
  }
  if (f.partial) out.push({ kind: 'partial', label: 'Partial count', text: f.partial });
  return out;
}
