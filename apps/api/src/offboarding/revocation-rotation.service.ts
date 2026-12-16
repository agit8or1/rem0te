import { Injectable, Logger, OnModuleInit, Optional } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { EndpointsService } from '../endpoints/endpoints.service';
import { ContainmentService } from '../containment/containment.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { standardAgentMayRunCode } from '../update-trust/standard-agent';
import { isWindowsPlatform, readOnlyAgentOs } from '../common/platform';
import { runsSignedAgent } from '../common/agent-identity';
import { isUnassigned } from '../common/unassigned';
import { AccessRevocationEvents, type AccessRevokedEvent } from './access-revocation-events';
import { NOT_ROTATABLE_TEXT, planRevocationRotation, type NotRotatableReason } from './revocation-rotation';

/** At most this many computers are considered for one person in one revocation. */
export const REVOCATION_ROTATION_MAX = 500;

export type RevocationOutcome =
  | 'staged' | 'failed' | 'held' | 'not_rotatable' | 'already_pending' | 'rotated_since' | 'still_has_access';

export interface RevocationRotationResult {
  endpointId: string;
  name: string;
  customerId: string | null;
  disclosedToPersonAt: string;
  outcome: RevocationOutcome;
  stagedAt: string | null;
  reason?: NotRotatableReason | 'remote_pause';
  error?: string;
  text: string;
}

/**
 * Rotation after access is revoked (0.207, §201; revocation-rotation.ts).
 *
 * Every path that takes a person's access away emits an AccessRevokedEvent
 * (AccessRevocationEvents). This service hears it and, for every computer
 * whose permanent RustDesk password was disclosed to that person and that
 * has not been rotated since, stages a rotation through
 * EndpointsService.stageRotationAfterRevocation (a conditional write, the
 * audit row with logOrFail, taken back if the row cannot be written). It
 * never stages on a computer the person can still reach some other way, on a
 * Managed Secure Access computer, a Linux or macOS one, a standard agent that
 * is read-only (§194), one without a device secret, or an unassigned or
 * archived one; a `remote` containment pause holds it, as for rotate after
 * use, and the record says so.
 *
 * What it staged, held or could not stage is recorded as an automatic
 * offboarding case per customer (OffboardingCase, startedById the actor or
 * `system`), so the Offboarding page shows each rotation's live state from
 * the device's acknowledgement: staged, handed to the device, confirmed by
 * the agent at a time, failed, overdue. It never says "done" before an
 * acknowledgement and never says a session ended.
 *
 * Offboarding calls stageFor itself, so its answer carries the result; it
 * does not listen to its own event.
 */
@Injectable()
export class RevocationRotationService implements OnModuleInit {
  private readonly logger = new Logger('RevocationRotation');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly endpoints: EndpointsService,
    private readonly containment: ContainmentService,
    private readonly updateTrust: UpdateTrustService,
    @Optional() private readonly events?: AccessRevocationEvents,
  ) {}

  onModuleInit() {
    this.events?.on('rotation', async (e) => {
      if (e.trigger === 'offboarding') return;
      await this.handle(e);
    });
  }

  /** The last disclosure of each computer's password to this person, from their own non-denied reveal rows. */
  async disclosuresTo(userId: string): Promise<Map<string, Date>> {
    const rows = await this.prisma.activityLog.findMany({
      where: { actorId: userId, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: { not: null } },
      select: { resourceId: true, createdAt: true, metadata: true },
      orderBy: { createdAt: 'desc' }, take: 5000,
    });
    const last = new Map<string, Date>();
    for (const r of rows) {
      // Refused reveals are logged with the same action and a `denied` reason.
      if ((r.metadata as { denied?: unknown } | null)?.denied) continue;
      const cur = last.get(r.resourceId!);
      if (!cur || r.createdAt > cur) last.set(r.resourceId!, r.createdAt);
    }
    return last;
  }

  /** Whether this person still reaches this computer now, with a way to its credential (connect or edit), through any path. */
  private async stillReaches(userId: string, ep: { id: string; tenantId: string | null; customerId: string | null; accessMode: string }): Promise<boolean> {
    if (!ep.tenantId) return false;
    const actor = await this.endpoints.liveActor(userId, ep.tenantId, ep.customerId);
    if (!actor) return false;
    if (actor.isPlatformAdmin) return true;
    if (!ep.customerId || actor.businessId !== ep.customerId) return false;
    if (actor.technician) return this.acl.canReachEndpoint(actor, ep, new Date(), CAP.COMPUTERS_VIEW);
    if (!this.acl.can(actor, CAP.COMPUTERS_CONNECT) && !this.acl.can(actor, CAP.COMPUTERS_EDIT)) return false;
    return this.acl.canReachEndpoint(actor, ep);
  }

  /**
   * Decide, and stage where due, for one person losing access in a scope.
   * Read-mostly: the only writes are each staging and its audit row.
   */
  async stageFor(e: AccessRevokedEvent): Promise<RevocationRotationResult[]> {
    const disclosed = await this.disclosuresTo(e.userId);
    if (!disclosed.size) return [];
    const ids = [...disclosed.keys()].filter((id) => !e.endpointIds?.length || e.endpointIds.includes(id));
    if (!ids.length) return [];
    const eps = await this.prisma.endpoint.findMany({
      where: { id: { in: ids }, ...(e.customerId ? { customerId: e.customerId } : {}) },
      select: {
        id: true, name: true, tenantId: true, customerId: true, status: true, accessMode: true, platform: true, updateChannel: true, signedSeenAt: true,
        msaManaged: { select: { state: true } },
        rustdeskNode: { select: { id: true, agentSecretHash: true, pendingPasswordAt: true, rotationAckAt: true, rotationRequestedAt: true } },
      },
      orderBy: { name: 'asc' }, take: REVOCATION_ROTATION_MAX,
    });
    const standardMayChange = standardAgentMayRunCode(await this.updateTrust.gateForHeartbeat('legacy'));
    const paused = new Map<string, boolean>();
    const out: RevocationRotationResult[] = [];
    for (const ep of eps) {
      const node = ep.rustdeskNode;
      if (!node) continue;
      const at = disclosed.get(ep.id)!;
      const base = { endpointId: ep.id, name: ep.name, customerId: ep.customerId, disclosedToPersonAt: at.toISOString() };
      // Only asked when it matters: a rotation acknowledged since needs nothing.
      const ackedSince = !!node.rotationAckAt && node.rotationAckAt >= at;
      const d = planRevocationRotation({
        disclosedToPersonAt: at,
        archived: ep.status === 'ARCHIVED',
        unassigned: isUnassigned(ep),
        hasDeviceSecret: !!node.agentSecretHash,
        msaManaged: !!ep.msaManaged,
        readOnlyOs: !!readOnlyAgentOs(ep.platform),
        standardReadOnly: !standardMayChange && isWindowsPlatform(ep.platform) && !runsSignedAgent({ updateChannel: ep.updateChannel, signedSeenAt: ep.signedSeenAt }),
        pendingPasswordAt: node.pendingPasswordAt,
        rotationAckAt: node.rotationAckAt,
        stillReaches: ackedSince ? false : await this.stillReaches(e.userId, ep),
      });
      if (d.action === 'rotated_since') { out.push({ ...base, outcome: 'rotated_since', stagedAt: null, text: `Already rotated: the agent confirmed a new password at ${d.ackAt}, after this person last saw it.` }); continue; }
      if (d.action === 'still_has_access') { out.push({ ...base, outcome: 'still_has_access', stagedAt: null, text: 'Not rotated: this person still reaches the device another way. Removing that access stages it.' }); continue; }
      if (d.action === 'not_rotatable') { out.push({ ...base, outcome: 'not_rotatable', stagedAt: null, reason: d.reason, text: NOT_ROTATABLE_TEXT[d.reason] }); continue; }
      if (d.action === 'already_pending') { out.push({ ...base, outcome: 'already_pending', stagedAt: d.stagedAt, text: `A rotation staged at ${d.stagedAt} is already waiting for the agent to confirm it.` }); continue; }
      const key = ep.customerId ?? '';
      if (!paused.has(key)) paused.set(key, !!(await this.containment.blocking('remote', ep.customerId)));
      if (paused.get(key)) {
        out.push({ ...base, outcome: 'held', stagedAt: null, reason: 'remote_pause', text: 'Held: a remote containment pause is in force for this customer, so nothing is handed to the device. Rotate it once the pause is lifted (rotate after use also stages it then).' });
        continue;
      }
      try {
        const r = await this.endpoints.stageRotationAfterRevocation(ep.id, {
          nodeId: node.id, disclosedToPersonAt: at, requestedBefore: node.rotationRequestedAt, subjectUserId: e.userId, trigger: e.trigger, actorId: e.actorId,
        });
        if (r.staged) {
          out.push({ ...base, outcome: 'staged', stagedAt: r.stagedAt!.toISOString(), text: 'Staged: the device applies the new password at its next check-in. The old password keeps working until the agent confirms it.' });
        } else {
          const now = await this.prisma.rustdeskNode.findUnique({ where: { id: node.id }, select: { pendingPasswordAt: true, rotationAckAt: true } });
          if (now?.pendingPasswordAt) out.push({ ...base, outcome: 'already_pending', stagedAt: now.pendingPasswordAt.toISOString(), text: `A rotation staged at ${now.pendingPasswordAt.toISOString()} is already waiting for the agent to confirm it.` });
          else if (now?.rotationAckAt && now.rotationAckAt >= at) out.push({ ...base, outcome: 'rotated_since', stagedAt: null, text: `Already rotated: the agent confirmed a new password at ${now.rotationAckAt.toISOString()}.` });
          else out.push({ ...base, outcome: 'failed', stagedAt: null, error: 'the device changed while the rotation was staged', text: 'Failed: the device changed while the rotation was staged. The old password still works. Rotate it from the device page.' });
        }
      } catch (err) {
        const code = (err as { response?: { code?: string } })?.response?.code;
        const why = code === 'AUDIT_UNAVAILABLE' ? 'the audit log could not be written, so nothing was staged' : ((err as Error).message ?? 'error').slice(0, 200);
        out.push({ ...base, outcome: 'failed', stagedAt: null, error: why, text: `Failed: ${why}. The old password still works.` });
      }
    }
    return out;
  }

  /**
   * An event from anywhere but offboarding: stage, then record what needs a
   * person's attention as an automatic case per customer, audited.
   */
  async handle(e: AccessRevokedEvent): Promise<{ results: RevocationRotationResult[]; caseIds: string[] }> {
    const results = await this.stageFor(e);
    const notable = results.filter((r) => ['staged', 'failed', 'held', 'not_rotatable'].includes(r.outcome));
    if (!notable.length) return { results, caseIds: [] };
    const byCustomer = new Map<string | null, RevocationRotationResult[]>();
    for (const r of notable) byCustomer.set(r.customerId, [...(byCustomer.get(r.customerId) ?? []), r]);
    const caseIds: string[] = [];
    const tenant = await this.prisma.user.findUnique({ where: { id: e.userId }, select: { memberships: { select: { tenantId: true }, take: 1 } } });
    for (const [customerId, rows] of byCustomer) {
      const c = await this.recordCase(e, customerId, rows, tenant?.memberships[0]?.tenantId ?? null);
      caseIds.push(c);
    }
    this.logger.log(`${e.trigger}: ${results.filter((r) => r.outcome === 'staged').length} rotation(s) staged, ${results.filter((r) => r.outcome === 'failed').length} failed, ${results.filter((r) => r.outcome === 'held').length} held`);
    return { results, caseIds };
  }

  /** One automatic case per customer, so its owner sees only its own computers. */
  private async recordCase(e: AccessRevokedEvent, customerId: string | null, rows: RevocationRotationResult[], fallbackTenantId: string | null): Promise<string> {
    const tenantId = customerId ? (await this.prisma.customer.findUnique({ where: { id: customerId }, select: { tenantId: true } }))?.tenantId ?? fallbackTenantId : fallbackTenantId;
    const rotations = rows.map((r) => ({
      endpointId: r.endpointId, name: r.name, stagedAt: r.outcome === 'staged' ? r.stagedAt : null,
      // 0.222 (§217): when this person was last shown it, for what the server knows afterwards.
      disclosedAt: r.disclosedToPersonAt,
      ...(r.outcome === 'failed' ? { error: r.error } : {}),
      ...(r.outcome === 'held' || r.outcome === 'not_rotatable' ? { notStaged: r.reason, notStagedText: r.text } : {}),
    }));
    const failed = rows.some((r) => r.outcome === 'failed');
    const steps = [
      {
        key: 'rotation', label: `Credential rotation after access was revoked (${e.trigger.replace(/_/g, ' ')})`,
        state: failed ? 'failed' : 'pending',
        count: rows.filter((r) => r.outcome === 'staged').length,
        detail: 'Staged automatically for every device whose permanent password this person was shown and that had not been rotated since. A rotation is done only when the agent confirms it.',
      },
    ];
    const rec = await this.prisma.offboardingCase.create({
      data: {
        tenantId, subjectUserId: e.userId, customerId, startedById: e.actorId ?? 'system',
        steps: { steps, rotations, automatic: { trigger: e.trigger } } as unknown as Prisma.InputJsonValue,
        notes: `Automatic: ${e.trigger.replace(/_/g, ' ')}.`,
      },
    });
    await this.audit.log({
      tenantId: tenantId ?? undefined, customerId: customerId ?? undefined, actorId: e.actorId ?? undefined, actorIp: e.actorIp,
      action: 'ACCESS_REVOCATION_ROTATIONS', resource: 'user', resourceId: e.userId,
      meta: {
        caseId: rec.id, trigger: e.trigger,
        staged: rows.filter((r) => r.outcome === 'staged').map((r) => r.endpointId),
        failed: rows.filter((r) => r.outcome === 'failed').map((r) => r.endpointId),
        held: rows.filter((r) => r.outcome === 'held').map((r) => r.endpointId),
        notRotatable: rows.filter((r) => r.outcome === 'not_rotatable').map((r) => r.endpointId),
      },
    });
    return rec.id;
  }
}
