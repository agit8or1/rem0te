/**
 * 0.172 (§162): words for a template or schedule preview, and for a plan's
 * per-device outcomes. Pure: no imports, no clock, no fetch. Every fact comes
 * from the server's preview (POST /templates/preview, GET
 * /automation/schedules/:id/preview) or the job view; this file only says it.
 */

export interface PreviewApproval {
  signer: 'not_configured' | 'unreachable' | 'answered';
  mode: 'direct' | 'signed' | null;
  approvalsRequired: number | null;
  customerSignoff: boolean | null;
  approvers: number | null;
  customerApprovers: number | null;
}

export interface PreviewTargetRow { endpointId: string; hostname: string; eligible: boolean; code: string | null; why: string | null }

/** Who would approve it, in one sentence. Unknown is said, never "nobody". */
export function approvalWords(a: PreviewApproval | null): string {
  if (!a) return 'Who approves depends on the customer: a request names devices of one customer only.';
  if (a.signer === 'not_configured') return 'No approval signer is set up on this server, so nothing can be requested yet.';
  if (a.signer === 'unreachable') return 'The approval signer did not answer, so who would approve is not known right now.';
  if (a.mode === 'direct') return 'Direct mode: it is signed when it is requested, by nobody else. Your request is recorded in the audit log.';
  const people = a.approvers === null
    ? 'how many people could approve is not known (the signer is older than 0.172)'
    : a.approvers === 0 ? 'nobody on the signer\'s roster can approve for this customer yet'
    : `${a.approvers} ${a.approvers === 1 ? 'person' : 'people'} on the signer's roster could approve`;
  const signoff = a.customerSignoff
    ? ` It also needs the customer's sign-off (${a.customerApprovers === null ? 'number of customer approvers not known' : `${a.customerApprovers} customer approver${a.customerApprovers === 1 ? '' : 's'}`}).`
    : '';
  return `Needs ${a.approvalsRequired} approval${a.approvalsRequired === 1 ? '' : 's'} on the approval page; ${people}.${signoff}`;
}

/** "3 of 5 devices would be named; 2 refused; 1 you cannot see." */
export function countsWords(c: { named: number; eligible: number; refused: number; hidden: number }): string {
  const parts = [`${c.eligible} of ${c.named} device${c.named === 1 ? '' : 's'} would be in the plan`];
  if (c.refused) parts.push(`${c.refused} would be refused`);
  if (c.hidden) parts.push(`${c.hidden} you cannot see ${c.hidden === 1 ? 'is' : 'are'} left out and not named`);
  return `${parts.join('; ')}.`;
}

export const RISK_WORDS: Record<string, string> = {
  low: 'Standard: one approval in signed mode.',
  high: 'Higher impact: two approvals in signed mode.',
};

export const ROLLBACK_WORDS: Record<string, string> = {
  none: 'It cannot be undone by Rem0te.',
  inverse: 'Another catalog action undoes it.',
  read_only: 'It changes nothing, so there is nothing to undo.',
};

/** A target status, as a tone and a word. */
export function outcomeTone(status: string): { tone: 'success' | 'critical' | 'warning' | 'pending' | 'unknown' | 'neutral'; label: string } {
  switch (status) {
    case 'SUCCEEDED': return { tone: 'success', label: 'Succeeded' };
    case 'FAILED': return { tone: 'critical', label: 'Failed' };
    case 'REFUSED_BY_ENDPOINT': return { tone: 'critical', label: 'Refused by the device' };
    case 'NOT_EXECUTED': return { tone: 'warning', label: 'Not executed' };
    case 'UNKNOWN': return { tone: 'unknown', label: 'Uncertain' };
    case 'CANCELED': return { tone: 'neutral', label: 'Canceled' };
    case 'PENDING': return { tone: 'pending', label: 'Waiting' };
    case 'DISPATCHED': return { tone: 'pending', label: 'Delivered, waiting for the result' };
    default: return { tone: 'unknown', label: status.charAt(0) + status.slice(1).toLowerCase().replace(/_/g, ' ') };
  }
}
