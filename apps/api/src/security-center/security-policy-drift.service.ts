import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { SecurityPoliciesService } from './security-policies.service';
import { driftChange, type DriftState } from './policies';

/**
 * Policy drift (0.128, sec.policy-drift, §121; docs/security-policies.md).
 *
 * The only writer of SecurityPolicyDrift. `record` is called from one
 * place, SecurityScoresService.sweep, for each computer it snapshots. It
 * asks SecurityPoliciesService for each policy's state on the computer now
 * (the same rule the console reads), reads the last row of each history,
 * and inserts a row only where the state changed (policies.ts
 * driftChange). A policy that stops reaching the computer is recorded as
 * `not_covered`.
 *
 * Why the score sweep and not where findings are assessed: a policy's
 * compliance changes for more reasons than a new finding. Evidence goes
 * stale with time, an exception expires, an assignment or a revision
 * changes. Only a pass that visits every computer on a schedule sees all of
 * them, and the score sweep already does that, bounded, after ending
 * expired exceptions. The score sweep's off switch stops it with the scores.
 *
 * **History only.** A row raises no alert, sends no notification or
 * e-mail, calls no webhook or PSA and writes no audit entry (a change seen
 * on every device every day would bury the audit log, as findings would).
 * Alerting on drift is sec.policy-drift-alerts, planned.
 *
 * Each row names the row it follows (`previousId`, unique), so two sweepers
 * reaching the same computer cannot both continue its history: the second
 * insert fails on the unique index and is dropped. Rows are never updated
 * (0119's trigger).
 */
@Injectable()
export class SecurityPolicyDriftService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly policies: SecurityPoliciesService,
  ) {}

  /** Record every policy's change on one computer. Returns how many rows were written. */
  async record(endpointId: string, now = Date.now()): Promise<number> {
    const cur = await this.policies.policyStates(endpointId, now);
    if (!cur) return 0;
    const last = await this.prisma.securityPolicyDrift.findMany({
      where: { endpointId },
      orderBy: [{ policyId: 'asc' }, { at: 'desc' }], distinct: ['policyId'],
      select: { id: true, policyId: true, toState: true, revision: true },
    });
    const prev = new Map(last.map((r) => [r.policyId, r]));
    const ids = new Set([...cur.states.keys(), ...prev.keys()]);
    let written = 0;
    for (const policyId of ids) {
      const p = prev.get(policyId) ?? null;
      const here = cur.states.get(policyId);
      const next: DriftState = here ? here.state : 'not_covered';
      if (!driftChange((p?.toState as DriftState | undefined) ?? null, next)) continue;
      try {
        await this.prisma.securityPolicyDrift.create({
          data: {
            id: randomBytes(16).toString('hex'), endpointId, tenantId: cur.tenantId, customerId: cur.customerId, policyId,
            revision: here?.revision ?? p?.revision ?? 1, fromState: p?.toState ?? null, toState: next, previousId: p?.id ?? null, at: new Date(now),
          },
        });
        written++;
      } catch (e) {
        // Another sweeper continued this history first (the unique previousId); its row stands.
        if ((e as { code?: string })?.code !== 'P2002') throw e;
      }
    }
    return written;
  }
}
