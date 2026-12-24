/**
 * 0.295 (§302, cs.proposal-status-events): PROPOSED P28 (`proposal_events_v1`,
 * INTEGRATION_COORDINATION.md §12J, answers ClientSt0r's R7). NOT AGREED by
 * ClientSt0r: built, switched off.
 *
 * An action proposal's status as signed `rem0te-event-v1` events, one stream
 * per proposal, sequence from 1. This module is pure but for the P19 gate
 * (proposalEventsOffered, which reads the peer's cached capabilities): which `proposal.*`
 * types a plan has passed through since the last one written, and the P25
 * proposal view an event carries. It decides nothing about a plan: the plan's
 * status is the approval signer's and the agent's (ActionsService), and the
 * recovery verdict is the monitor's (§287). A peer that reads these events
 * learns what rem0te decided; it never decides anything.
 */
import type { ActionJob } from '@prisma/client';
import { CONTRACT, ProposalEvent, type ActionProposal, type ActionProposalR8, PROPOSAL_EVENT_TYPES } from './contract';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { peerCapabilities } from './timeline.client';

export const PROPOSAL_EVENTS_FEATURE = 'proposal_events_v1' as const;
export type ProposalStep = (typeof PROPOSAL_EVENT_TYPES)[number] extends `proposal.${infer S}` ? S : never;

/** P19: this server's switch first (the peer is not asked while it is off), then the peer's signed features. False on any doubt. */
export async function proposalEventsOffered(peer: Peer): Promise<boolean> {
  if (!proposedFeatureOn(PROPOSAL_EVENTS_FEATURE) || !peer.capabilitiesUrl) return false;
  const caps = await peerCapabilities.get(peer);
  return caps.ok && proposedFeatureActive(PROPOSAL_EVENTS_FEATURE, caps.doc);
}

/** A stream that reached one of these writes nothing more. `succeeded` waits for the monitor's verdict. */
export const FINAL_STEPS: ReadonlySet<string> = new Set(['rejected', 'canceled', 'expired', 'failed', 'not_executed', 'verified', 'unresolved']);

type Facts = Pick<ActionJob, 'status' | 'notBefore' | 'recoveryVerification' | 'recoveryCheckedAt'>;

/** The steps a plan in this state has passed through, in order. */
export function pathOf(j: Facts, now: Date, wasScheduled: boolean): ProposalStep[] {
  const approved: ProposalStep[] = ['awaiting_approval', 'approved'];
  if (wasScheduled || (j.status === 'APPROVED' && j.notBefore > now)) approved.push('scheduled');
  const ran: ProposalStep[] = [...approved, 'dispatched'];
  switch (j.status) {
    case 'AWAITING_APPROVAL': return ['awaiting_approval'];
    case 'APPROVED': return approved;
    case 'REJECTED': return ['awaiting_approval', 'rejected'];
    case 'CANCELED': return ['awaiting_approval', 'canceled'];
    case 'EXPIRED': return ['awaiting_approval', 'expired'];
    case 'DISPATCHED': return ran;
    case 'FAILED': case 'REFUSED_BY_ENDPOINT': return [...ran, 'failed'];
    case 'NOT_EXECUTED': return [...ran, 'not_executed'];
    case 'UNKNOWN': return [...ran, 'unknown'];
    case 'SUCCEEDED': {
      const v = j.recoveryCheckedAt ? j.recoveryVerification : null;
      return [...ran, 'succeeded', ...(v === 'verified' ? ['verified' as const] : v === 'unresolved' ? ['unresolved' as const] : [])];
    }
    default: return [];
  }
}

/**
 * The steps to write after `last` (null: nothing written yet, so the whole
 * path). A plan that moved somewhere `last` is not on (an UNKNOWN later
 * reconciled to SUCCEEDED) writes only where it is now, never a step again.
 */
export function stepsAfter(last: string | null, j: Facts, now: Date): ProposalStep[] {
  if (last && FINAL_STEPS.has(last)) return [];
  const path = pathOf(j, now, last === 'scheduled');
  if (!last) return path;
  const at = path.indexOf(last as ProposalStep);
  if (at >= 0) return path.slice(at + 1);
  const tail = path.slice(path.indexOf('dispatched') + 1);
  return tail.length ? tail : [];
}

/** P25's view: revision 3's, plus the alert it was for, the approved window start and the monitor's verdict. */
export function proposalViewR8(base: ActionProposal, j: Pick<ActionJob, 'status' | 'notBefore' | 'recoveryAlertId' | 'recoveryVerification' | 'recoveryCheckedAt'>): ActionProposalR8 {
  const approvedOnce = !['AWAITING_APPROVAL', 'REJECTED', 'CANCELED', 'EXPIRED'].includes(j.status);
  const v = j.recoveryCheckedAt && (j.recoveryVerification === 'verified' || j.recoveryVerification === 'unresolved' || j.recoveryVerification === 'unavailable') ? j.recoveryVerification : null;
  return {
    ...base,
    alert_id: j.recoveryAlertId ?? null,
    scheduled_for: approvedOnce ? j.notBefore.toISOString() : null,
    verification: v ? { state: v, alert_id: j.recoveryAlertId ?? null, observed_at: j.recoveryCheckedAt!.toISOString() } : null,
  };
}

/** One event body, parsed so nothing the proposed schema would refuse is signed. */
export function proposalEvent(i: { eventId: string; sequence: number; step: ProposalStep; occurredAt: Date; peerId: string; organizationId: string; jobId: string; proposal: ActionProposalR8 }): ProposalEvent {
  return ProposalEvent.parse({
    contract: CONTRACT, event_id: i.eventId, sequence: i.sequence, type: `proposal.${i.step}`, occurred_at: i.occurredAt.toISOString(),
    peer_id: i.peerId, organization_id: i.organizationId, job_id: i.jobId, proposal: i.proposal,
  });
}
