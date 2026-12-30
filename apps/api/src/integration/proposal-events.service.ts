import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { Prisma, type ActionJob } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { ActionsService } from '../actions/actions.service';
import { toProposal } from './action-proposals.service';
import { loadTrust, type Peer } from './peers';
import { proposedFeatureOn } from './proposed-features';
import { signEvent } from './signer';
import { FINAL_STEPS, PROPOSAL_EVENTS_FEATURE, proposalEvent, proposalEventsOffered, proposalViewR8, stepsAfter } from './proposal-events';

const PASS_LIMIT = 100;
/** A proposal older than this is not followed: a stream starts only for a recent plan. */
const FOLLOW_DAYS = 30;

/**
 * 0.295 (§302, cs.proposal-status-events): PROPOSED P28, built and switched
 * off. A step of the revision 3 progress sweep (no timer of its own): for
 * every recent ClientSt0r proposal of a peer that is offered the feature, it
 * writes one signed `proposal.<step>` event for each step the plan passed
 * through since the last one written, in order, on the proposal's own
 * sequence from 1. It reads plans and writes only IntegrationProposalStream
 * and IntegrationProposalEvent rows; it asks the approval signer for a
 * waiting plan's status as every read of a plan does, and nothing else. It
 * sends nothing: the integration worker delivers the events and the peer may
 * read them again at GET /action-proposals/{job_id}/events?after=. Each step
 * is a conditional write from the step before it, so two passes never write
 * a step twice. Polling GET /action-proposals/{job_id} is unchanged.
 */
@Injectable()
export class ProposalEventsService {
  private readonly logger = new Logger('ProposalEvents');
  constructor(private readonly prisma: PrismaService, private readonly actions: ActionsService) {}

  async pass(now = new Date()): Promise<number> {
    if (!proposedFeatureOn(PROPOSAL_EVENTS_FEATURE)) return 0;
    const trust = loadTrust();
    if (!trust) return 0;
    let written = 0;
    for (const peer of trust.peers.values()) {
      if (!(await proposalEventsOffered(peer))) continue;
      const jobs = await this.prisma.actionJob.findMany({
        where: {
          integrationPeer: peer.id, integrationKey: { not: null }, via: 'clientst0r',
          createdAt: { gte: new Date(now.getTime() - FOLLOW_DAYS * 86_400_000) },
          OR: [{ proposalStream: null }, { proposalStream: { lastStep: { notIn: [...FINAL_STEPS] } } }],
        },
        orderBy: { updatedAt: 'asc' }, take: PASS_LIMIT, include: { proposalStream: true },
      });
      for (const j of jobs) {
        try { written += await this.follow(peer, j, now); } catch (e) { this.logger.warn(`proposal ${j.id}: ${(e as Error).message}`); }
      }
    }
    return written;
  }

  private async follow(peer: Peer, j0: ActionJob & { proposalStream: { lastStep: string | null } | null }, now: Date): Promise<number> {
    // What every read of a plan does: pull the approval signer's decision in.
    const j = j0.status === 'AWAITING_APPROVAL' ? { ...j0, ...(await this.actions.refresh(j0)) } : j0;
    const last = j0.proposalStream?.lastStep ?? null;
    const steps = stepsAfter(last, j, now);
    if (!steps.length) return 0;
    const map = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_customerId: { peerId: peer.id, customerId: j.customerId } } });
    if (!map || map.revokedAt) return 0; // no organization to report it to now; nothing is written
    const view = proposalViewR8(toProposal(j, j.integrationKey!), j);
    return this.prisma.$transaction(async (tx) => {
      if (!j0.proposalStream) {
        // The first writer creates the stream; a second one at once fails on the primary key and writes nothing.
        await tx.integrationProposalStream.create({ data: { jobId: j.id, peerId: peer.id, customerId: j.customerId } });
      }
      let from = last;
      let n = 0;
      for (const step of steps) {
        const moved = await tx.integrationProposalStream.updateMany({ where: { jobId: j.id, lastStep: from }, data: { lastStep: step, lastSequence: { increment: 1 } } });
        if (moved.count !== 1) return n; // another pass moved it first
        const s = await tx.integrationProposalStream.findUniqueOrThrow({ where: { jobId: j.id }, select: { lastSequence: true } });
        const ev = proposalEvent({ eventId: randomUUID(), sequence: s.lastSequence, step, occurredAt: new Date(), peerId: peer.id, organizationId: map.externalOrgId, jobId: j.id, proposal: view });
        const sig = signEvent(ev);
        await tx.integrationProposalEvent.create({
          data: { id: ev.event_id, jobId: j.id, peerId: peer.id, externalOrgId: map.externalOrgId, customerId: j.customerId, sequence: ev.sequence, type: ev.type, body: ev as unknown as Prisma.InputJsonValue, signature: sig.sig, keyId: sig.kid },
        });
        from = step;
        n++;
      }
      return n;
    });
  }
}
