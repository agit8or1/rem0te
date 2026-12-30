import type { Prisma } from '@prisma/client';

/**
 * 0.303 (§236, dm.agent-removed-secret-retire; the owner's decision of
 * 2026-12-27): the agent's last report retires the device secret it was
 * sent with, as a rotation retires one (§198). The removal deletes the
 * secret at the computer; this makes a copy taken before it worthless:
 * every device route refuses a node with no bound secret, and the heartbeat
 * refuses the retired one as `secret_retired`. Re-enrolment binds a new one
 * (a claim token made for the computer, or an accepted device secret).
 *
 * One conditional write, in the same transaction as the audit row: only the
 * secret that authenticated the report, so a re-enrolment that raced it is
 * never undone. agentSecretSetAt is left alone, so §240's marker (an audit
 * row newer than it) still shows the removal.
 */
export async function retireRemovedSecret(tx: Prisma.TransactionClient, endpointId: string, agentSecretHash: string): Promise<number> {
  const r = await tx.rustdeskNode.updateMany({
    where: { endpointId, agentSecretHash },
    data: {
      agentSecretHash: null, retiredSecretHash: agentSecretHash, retiredSecretSeenAt: null,
      pendingSecretHash: null, pendingSecretAt: null, secretRotationRequestedAt: null, secretRotationRequestedById: null,
      candidateSecretHash: null, candidateSecretSeenAt: null, candidateSecretFirstAt: null,
      candidateSecretIp: null, candidateSecretConflict: false, candidatePassword: null,
    },
  });
  return r.count;
}
