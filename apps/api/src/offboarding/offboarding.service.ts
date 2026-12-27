import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException, Optional } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { EndpointsService } from '../endpoints/endpoints.service';
import { PLATFORM_PERM } from '../rbac/platform-permissions';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { BULK_ROTATE_MAX, ROTATION_OVERDUE_HOURS, needsRotation, rotationEvidence } from '../remote-access/rotation-evidence';
import { OPEN_STATUSES } from '../sessions/session-state';
import { AccessRevocationEvents } from './access-revocation-events';
import { RevocationRotationService, type RevocationRotationResult } from './revocation-rotation.service';
import { LEGACY_SESSION_WARNING, MANAGED_SESSION_NOTE, NOT_ROTATABLE_TEXT, rotationStatusText, type RotationRowState } from './revocation-rotation';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { msaPasswordKnowledge, UNROTATABLE_ALERT_REASONS } from '../monitoring/rotation-alerts';
import { NOT_DELIVERED_STANDARD, NOT_DELIVERED_STANDARD_TEXT } from '../update-trust/standard-agent';
import { SupportInvitationsService } from '../support-invitations/support-invitations.service';
import { CONNECT_WINDOW_MS } from '../support-invitations/invitation-policy';

/**
 * One rotation as recorded on a case: staged (stagedAt), refused (error), or
 * not staged with the reason. 0.222 (§217): `disclosedAt` (when this person
 * was last shown the password, from new cases on), and for a row the server
 * can never stage (UNROTATABLE_ALERT_REASONS) a person's attestation that
 * the password was changed on the device: who and when. Never "rotated".
 */
interface CaseRotation {
  endpointId: string; name: string; stagedAt: string | null; error?: string; notStaged?: string; notStagedText?: string;
  disclosedAt?: string;
  attestedAt?: string; attestedById?: string; attestedBy?: string;
}

export type StepState = 'done' | 'pending' | 'skipped' | 'failed';
export interface OffboardingStep { key: string; label: string; state: StepState; detail?: string; count?: number }

/**
 * Offboarding: remove a person's access and deal with what they already have.
 *
 * Two things are kept honest throughout, in the API and the UI copy alike:
 *
 *   - Revoking portal access stops NEW connections through Rem0te at once
 *     (memberships, grants and assignments are re-read on every request and
 *     every token redemption). It does nothing to a RustDesk password the
 *     person already saw. Only rotating that computer's credential does.
 *   - Rotation is the existing protocol: a new password is staged and the
 *     computer applies and acknowledges it on its next check-in. Until then
 *     it is PENDING, never "done", and an offline computer can stay pending
 *     indefinitely. Rotation does not end a RustDesk session already open.
 *
 * Scope:
 *   business  A Business Owner (or Platform Admin) offboards someone from ONE
 *             business: their membership there, their grants on its
 *             computers, technician assignments into it, unredeemed tokens
 *             for its computers, and rotation of its computers only. The
 *             account itself is suspended only if this business is all the
 *             person has, or the actor is a Platform Admin.
 *   platform  A Platform Admin, or a holder of `technicians:manage` for an
 *             MSP technician account (no business membership): every
 *             assignment and group membership, the account, all tokens.
 */
@Injectable()
export class OffboardingService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly endpoints: EndpointsService,
    private readonly revocation: RevocationRotationService,
    private readonly updateTrust: UpdateTrustService,
    private readonly invitations: SupportInvitationsService,
    @Optional() private readonly events?: AccessRevocationEvents,
  ) {}

  // ── Authorization ────────────────────────────────────────────────────────

  async authorize(actor: ActorContext, subjectUserId: string, businessId?: string) {
    if (actor.technician) throw new ForbiddenException('Switch back to your own customer to offboard people');
    if (actor.userId === subjectUserId) throw new ForbiddenException('You cannot offboard yourself');
    const subject = await this.prisma.user.findUnique({
      where: { id: subjectUserId },
      select: {
        id: true, email: true, firstName: true, lastName: true, status: true, isPlatformAdmin: true,
        memberships: { select: { id: true, customerId: true, isActive: true, role: { select: { type: true } } } },
      },
    });
    if (!subject) throw new NotFoundException('User not found');
    if (subject.isPlatformAdmin && !actor.isPlatformAdmin) throw new ForbiddenException('Only a Platform Admin can offboard a Platform Admin');

    if (businessId) {
      const scope = this.acl.requireScope(actor, businessId);
      if (!actor.isPlatformAdmin && !this.acl.isBusinessOwner(actor)) {
        throw new ForbiddenException('Only a Business Owner can offboard people from this customer');
      }
      const membership = subject.memberships.find((m) => m.customerId === scope);
      if (membership) {
        // The role rules of every other change to this person (owners vs
        // users). 0.183 (§173): offboarding from one business only takes away
        // access to it, so a member who also holds authority elsewhere may be
        // offboarded from here; suspending the account is refused below.
        this.acl.assertMayManageLevel(actor, { roleType: membership.role.type, isPlatformAdmin: subject.isPlatformAdmin, userId: subject.id });
      } else {
        // 0.183 (§173, M1): a non-member is reached here only through an
        // active, approved, direct assignment into this business. A revoked,
        // pending or denied one, or reach through a technician group, is not
        // this business's person to offboard (revoke the group's assignment).
        const now = new Date();
        const assigned = await this.prisma.technicianAssignment.count({
          where: {
            customerId: scope, userId: subject.id, revokedAt: null,
            approvalStatus: { in: ['APPROVED', 'NOT_REQUIRED'] },
            OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
          },
        });
        const grants = await this.prisma.computerAccess.count({ where: { userId: subject.id, endpoint: { customerId: scope } } });
        if (!assigned && !grants) throw new NotFoundException('That person has no access to this customer');
      }
      return { subject, businessId: scope as string, kind: 'business' as const };
    }

    const isTechAccount = subject.memberships.length === 0;
    if (!actor.isPlatformAdmin && !(isTechAccount && this.acl.hasPlatformPermission(actor, PLATFORM_PERM.TECHNICIANS_MANAGE))) {
      throw new ForbiddenException('Offboarding across every customer needs a Platform Admin (or technicians:manage, for a technician account)');
    }
    return { subject, businessId: null, kind: 'platform' as const };
  }

  // ── What the person obtained ─────────────────────────────────────────────

  /** Computers whose credential this person has had in hand, from the records that show it. */
  private async credentialsObtained(subjectUserId: string, businessId: string | null) {
    const epWhere = businessId ? { customerId: businessId } : {};
    const [reveals, grants, launches] = await Promise.all([
      this.prisma.activityLog.findMany({
        where: { actorId: subjectUserId, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint' },
        select: { resourceId: true, createdAt: true, metadata: true }, orderBy: { createdAt: 'desc' }, take: 1000,
      }),
      this.prisma.connectionGrant.findMany({
        where: { userId: subjectUserId, usedAt: { not: null }, endpoint: epWhere },
        select: { endpointId: true, usedAt: true }, orderBy: { usedAt: 'desc' }, take: 1000,
      }),
      this.prisma.launcherToken.findMany({
        where: { userId: subjectUserId, usedAt: { not: null }, targetEndpointId: { not: null } },
        select: { targetEndpointId: true, usedAt: true }, orderBy: { usedAt: 'desc' }, take: 1000,
      }),
    ]);
    const last = new Map<string, { at: Date; how: Set<string> }>();
    const add = (id: string | null, at: Date | null, how: string) => {
      if (!id || !at) return;
      const cur = last.get(id) ?? { at, how: new Set<string>() };
      if (at > cur.at) cur.at = at;
      cur.how.add(how);
      last.set(id, cur);
    };
    for (const r of reveals) {
      // Refused reveals are logged with the same action and a `denied` reason.
      if ((r.metadata as { denied?: unknown } | null)?.denied) continue;
      add(r.resourceId, r.createdAt, 'revealed the password');
    }
    for (const g of grants) add(g.endpointId, g.usedAt, 'connected (credential released)');
    for (const l of launches) add(l.targetEndpointId, l.usedAt, 'connected through the launcher');

    const eps = await this.prisma.endpoint.findMany({
      where: { id: { in: [...last.keys()] }, ...epWhere, status: { not: 'ARCHIVED' } },
      select: {
        id: true, name: true, customerId: true, isOnline: true, lastSeenAt: true, platform: true, updateChannel: true, signedSeenAt: true,
        customer: { select: { name: true } },
        rustdeskNode: { select: { agentSecretHash: true, pendingPasswordAt: true, rotationAckAt: true } },
      },
    });
    // 0.210 (§205): a read-only standard agent is handed no rotation. It is
    // listed, cannot be ticked, and says the password stays valid there.
    const undeliverable = await this.updateTrust.undeliverableTo('rotation');
    // 0.207 (§201): the last time the password itself was disclosed to this
    // person (a reveal, a Connect script, a launcher grant that carried it).
    // Offboarding stages a rotation on every one not rotated since.
    const disclosed = await this.revocation.disclosuresTo(subjectUserId);
    return eps.map((e) => ({
      endpointId: e.id, name: e.name, businessId: e.customerId, businessName: e.customer?.name ?? null,
      lastObtainedAt: last.get(e.id)!.at.toISOString(), how: [...last.get(e.id)!.how],
      online: e.isOnline, lastSeenAt: e.lastSeenAt?.toISOString() ?? null,
      canRotate: !!e.rustdeskNode?.agentSecretHash && !undeliverable(e),
      standardAgent: undeliverable(e),
      notDeliveredText: undeliverable(e) ? NOT_DELIVERED_STANDARD_TEXT : null,
      rotationAlreadyPending: !!e.rustdeskNode?.pendingPasswordAt && !undeliverable(e),
      passwordDisclosedAt: disclosed.get(e.id)?.toISOString() ?? null,
      rotatedSinceDisclosure: !!disclosed.get(e.id) && !!e.rustdeskNode?.rotationAckAt && e.rustdeskNode.rotationAckAt >= disclosed.get(e.id)!,
      /** Staged by offboarding without being chosen: disclosed to this person, not rotated since, none pending. */
      rotatesAutomatically: !!disclosed.get(e.id) && !e.rustdeskNode?.pendingPasswordAt && !undeliverable(e)
        && !(e.rustdeskNode?.rotationAckAt && e.rustdeskNode.rotationAckAt >= disclosed.get(e.id)!),
    }));
  }

  /** Groups of computers that share one password, among those listed. */
  private async sharedPasswordGroups(endpointIds: string[], businessId: string | null) {
    if (!endpointIds.length) return [];
    // Compare against the whole business (or the businesses involved), so a
    // password shared with a computer the person never touched still shows.
    const pool = await this.prisma.endpoint.findMany({
      where: businessId ? { customerId: businessId, status: { not: 'ARCHIVED' } }
        : { customerId: { in: (await this.prisma.endpoint.findMany({ where: { id: { in: endpointIds } }, select: { customerId: true } })).map((e) => e.customerId).filter((x): x is string => !!x) }, status: { not: 'ARCHIVED' } },
      select: { id: true, name: true },
    });
    const fp = await this.endpoints.credentialFingerprints(pool.map((p) => p.id));
    const byHash = new Map<string, string[]>();
    for (const [id, h] of fp) byHash.set(h, [...(byHash.get(h) ?? []), id]);
    const names = new Map(pool.map((p) => [p.id, p.name]));
    return [...byHash.values()]
      .filter((ids) => ids.length > 1 && ids.some((id) => endpointIds.includes(id)))
      .map((ids) => ({ computers: ids.map((id) => ({ endpointId: id, name: names.get(id) ?? id })) }));
  }

  private async endpointIdsOf(businessId: string) {
    return (await this.prisma.endpoint.findMany({ where: { customerId: businessId }, select: { id: true } })).map((e) => e.id);
  }

  // ── Preview ──────────────────────────────────────────────────────────────

  async preview(actor: ActorContext, subjectUserId: string, businessId?: string) {
    const { subject, businessId: scope, kind } = await this.authorize(actor, subjectUserId, businessId);
    const epFilter = scope ? { endpoint: { customerId: scope } } : {};
    // Launcher tokens: the same scope execute() revokes in.
    const tokenScope = scope ? { OR: [{ targetEndpointId: { in: await this.endpointIdsOf(scope) } }, { supportSession: { customerId: scope } }] } : {};
    const [grants, assignments, groups, launcherTokens, connectionGrants, otherMemberships] = await Promise.all([
      this.prisma.computerAccess.count({ where: { userId: subject.id, ...epFilter } }),
      this.prisma.technicianAssignment.count({ where: { userId: subject.id, revokedAt: null, ...(scope ? { customerId: scope } : {}) } }),
      kind === 'platform' ? this.prisma.technicianGroupMember.count({ where: { userId: subject.id } }) : 0,
      this.prisma.launcherToken.count({ where: { userId: subject.id, usedAt: null, revokedAt: null, expiresAt: { gt: new Date() }, ...tokenScope } }),
      this.prisma.connectionGrant.count({ where: { userId: subject.id, usedAt: null, expiresAt: { gt: new Date() }, ...epFilter } }),
      scope ? this.prisma.membership.count({ where: { userId: subject.id, isActive: true, customerId: { not: scope } } }) : 0,
    ]);
    // 0.244.1 (§241): the support invitations execute() revokes (withdrawForPerson's own scope).
    const now = new Date();
    const supportInvitations = await this.prisma.supportInvitation.count({
      where: {
        createdById: subject.id, ...(scope ? { customerId: scope } : {}),
        OR: [
          { status: { in: ['CREATED', 'OPENED'] }, expiresAt: { gt: now } },
          { status: 'USED', usedAt: { gt: new Date(now.getTime() - CONNECT_WINDOW_MS) } },
        ],
      },
    });
    const credentials = await this.credentialsObtained(subject.id, scope);
    // 0.183 (§173, M1): from one business, the account is suspended only when
    // it is this business's own member and holds nothing anywhere else: no
    // other membership, no technician assignment in any state, no technician
    // group and no platform permission. Suspension ends the person's every
    // session and their work for every other customer.
    const ownMember = !!scope && subject.memberships.some((m) => m.customerId === scope);
    const elsewhere = scope && !actor.isPlatformAdmin ? await this.acl.outsideAuthority(subject.id, scope) : [];
    const canSuspendAccount = actor.isPlatformAdmin || kind === 'platform' || (ownMember && otherMemberships === 0 && elsewhere.length === 0);
    return {
      subject: { id: subject.id, email: subject.email, name: [subject.firstName, subject.lastName].filter(Boolean).join(' ') || subject.email, status: subject.status },
      scope: kind, businessId: scope,
      willRevoke: {
        membership: scope ? subject.memberships.some((m) => m.customerId === scope && m.isActive) : subject.memberships.some((m) => m.isActive),
        computerGrants: grants, technicianAssignments: assignments, groupMemberships: groups,
        unredeemedLauncherTokens: launcherTokens, unredeemedConnectionGrants: connectionGrants,
        supportInvitations,
      },
      canSuspendAccount,
      suspendBlockedReason: canSuspendAccount ? null : 'This person\'s account is not only this customer\'s: it also holds technician work, platform permissions or another customer. Only a Platform Admin can suspend the whole account.',
      credentialsObtained: credentials,
      sharedPasswords: await this.sharedPasswordGroups(credentials.map((c) => c.endpointId), scope),
      limits: [
        'Revoking access stops new connections through Rem0te immediately. It does not change any RustDesk password this person already saw.',
        'Every device whose permanent password this person was shown, and that has not been rotated since, gets a rotation staged automatically (0.207). You may add other devices they connected to.',
        'Rotating a computer\'s credential changes it on the computer at its next check-in. Until the computer acknowledges it, the old password still works. An offline computer stays pending until it comes back.',
        'Neither revoking access nor rotating ends a RustDesk session that is already open.',
        LEGACY_SESSION_WARNING,
        MANAGED_SESSION_NOTE,
      ],
    };
  }

  // ── Execute ──────────────────────────────────────────────────────────────

  async execute(
    actor: ActorContext,
    dto: { userId: string; businessId?: string; suspendAccount?: boolean; rotateEndpointIds?: string[]; notes?: string },
  ) {
    const pre = await this.preview(actor, dto.userId, dto.businessId);
    const { subject, businessId: scope, kind } = await this.authorize(actor, dto.userId, dto.businessId);
    const now = new Date();
    const steps: OffboardingStep[] = [];
    const epFilter = scope ? { endpoint: { customerId: scope } } : {};

    // Validate everything before the first write, so a refused request
    // changes nothing.
    if (dto.suspendAccount && !pre.canSuspendAccount) {
      throw new ForbiddenException(pre.suspendBlockedReason ?? 'Cannot suspend this account');
    }
    const wanted = new Set(dto.rotateEndpointIds ?? []);
    const eligible = pre.credentialsObtained.filter((c) => wanted.has(c.endpointId));
    if ([...wanted].some((id) => !eligible.some((c) => c.endpointId === id))) {
      throw new BadRequestException('Only devices this person obtained a credential for can be rotated here');
    }

    // 1. Membership(s).
    const m = await this.prisma.membership.updateMany({
      where: { userId: subject.id, isActive: true, ...(scope ? { customerId: scope } : {}) }, data: { isActive: false },
    });
    steps.push({ key: 'membership', label: scope ? 'Removed from this business' : 'All business memberships disabled', state: m.count ? 'done' : 'skipped', count: m.count });

    // 2. Account.
    if (dto.suspendAccount) {
      await this.prisma.user.update({ where: { id: subject.id }, data: { status: 'SUSPENDED', sessionsValidAfter: now } });
      steps.push({ key: 'account', label: 'Account suspended and every signed-in session ended', state: 'done' });
    } else {
      steps.push({ key: 'account', label: 'Account left active (access elsewhere is unchanged)', state: 'skipped' });
    }

    // 3. Grants, assignments, groups.
    const ca = await this.prisma.computerAccess.deleteMany({ where: { userId: subject.id, ...epFilter } });
    steps.push({ key: 'computer_grants', label: 'Per-device access removed', state: ca.count ? 'done' : 'skipped', count: ca.count });
    const ta = await this.prisma.technicianAssignment.updateMany({
      where: { userId: subject.id, revokedAt: null, ...(scope ? { customerId: scope } : {}) },
      data: { revokedAt: now, revokedById: actor.userId, revokeReason: 'offboarding' },
    });
    steps.push({ key: 'assignments', label: 'Technician assignments revoked', state: ta.count ? 'done' : 'skipped', count: ta.count });
    if (kind === 'platform') {
      const gm = await this.prisma.technicianGroupMember.deleteMany({ where: { userId: subject.id } });
      steps.push({ key: 'groups', label: 'Removed from technician groups', state: gm.count ? 'done' : 'skipped', count: gm.count });
    } else {
      const viaGroup = await this.prisma.technicianAssignment.count({
        where: { customerId: scope!, revokedAt: null, group: { members: { some: { userId: subject.id } } } },
      });
      steps.push({
        key: 'groups', label: 'Group-based access to this customer', state: viaGroup ? 'pending' : 'skipped', count: viaGroup,
        detail: viaGroup ? 'This person still reaches the business through a technician group. Remove them from the group, or revoke the group\'s assignment here.' : undefined,
      });
    }

    // 4. Unredeemed tokens and grants.
    const scopeEndpointIds = scope ? await this.endpointIdsOf(scope) : [];
    const lt = await this.prisma.launcherToken.updateMany({
      where: {
        userId: subject.id, usedAt: null, revokedAt: null, expiresAt: { gt: now },
        ...(scope ? { OR: [{ targetEndpointId: { in: scopeEndpointIds } }, { supportSession: { customerId: scope } }] } : {}),
      },
      data: { revokedAt: now },
    });
    const cg = await this.prisma.connectionGrant.updateMany({
      where: { userId: subject.id, usedAt: null, expiresAt: { gt: now }, ...epFilter }, data: { expiresAt: now },
    });
    steps.push({ key: 'tokens', label: 'Unredeemed launcher tokens and connection grants revoked', state: lt.count + cg.count ? 'done' : 'skipped', count: lt.count + cg.count });

    // 4b. 0.244.1 (§241): support invitations this person made and that are
    // still waiting (or used, inside their connect window), in scope. Revoked
    // outright, whatever access they keep elsewhere, each with its audited
    // reason 'offboarding' in the step's own transaction. Before this a link
    // outlived its maker's membership and still took a person's RustDesk ID.
    try {
      const inv = await this.invitations.withdrawForPerson(subject.id, { customerId: scope, reason: 'offboarding', trigger: 'offboarding', actorId: actor.userId, actorIp: actor.ip, onlyIfLost: false });
      steps.push({ key: 'support_invitations', label: 'Waiting support invitations revoked', state: inv ? 'done' : 'skipped', count: inv });
    } catch (e) {
      steps.push({ key: 'support_invitations', label: 'Waiting support invitations revoked', state: 'failed', detail: (e as Error).message?.slice(0, 200) });
    }

    // 5. Rotations. 0.207 (§201): automatic for every computer in scope whose
    // password was disclosed to this person and not rotated since
    // (RevocationRotationService, the same staging as rotate after use);
    // then the ones the actor also chose, through the console's own
    // rotation, as before.
    const rotations: CaseRotation[] = [];
    let auto: RevocationRotationResult[] = [];
    try {
      auto = await this.revocation.stageFor({ userId: subject.id, customerId: scope, trigger: 'offboarding', actorId: actor.userId, actorIp: actor.ip });
    } catch (e) {
      steps.push({ key: 'auto_rotation', label: 'Automatic rotation of disclosed passwords', state: 'failed', detail: (e as Error).message?.slice(0, 200) });
    }
    const handled = new Set<string>();
    for (const r of auto) {
      if (r.outcome === 'staged') rotations.push({ endpointId: r.endpointId, name: r.name, stagedAt: r.stagedAt });
      else if (r.outcome === 'failed') rotations.push({ endpointId: r.endpointId, name: r.name, stagedAt: null, error: r.error });
      else if (r.outcome === 'held' || r.outcome === 'not_rotatable') rotations.push({ endpointId: r.endpointId, name: r.name, stagedAt: null, notStaged: r.reason, notStagedText: r.text, disclosedAt: r.disclosedToPersonAt });
      if (r.outcome !== 'still_has_access') handled.add(r.endpointId);
    }
    for (const c of eligible) {
      if (handled.has(c.endpointId)) continue;
      // 0.210 (§205): not staged on a read-only standard agent, and recorded
      // as such (not as an error, and never as rotated): the password this
      // person had keeps working there until the computer is migrated.
      if (c.standardAgent) {
        rotations.push({ endpointId: c.endpointId, name: c.name, stagedAt: null, notStaged: 'standard_agent_read_only', notStagedText: NOT_ROTATABLE_TEXT.standard_agent_read_only });
        continue;
      }
      try {
        await this.endpoints.rotateCredential(actor, c.endpointId);
        rotations.push({ endpointId: c.endpointId, name: c.name, stagedAt: new Date().toISOString() });
      } catch (e) {
        rotations.push({ endpointId: c.endpointId, name: c.name, stagedAt: null, error: (e as Error).message });
      }
    }
    const notChosen = pre.credentialsObtained.filter((c) => !wanted.has(c.endpointId) && !handled.has(c.endpointId)).length;
    steps.push({
      key: 'rotation', label: 'Credential rotation',
      state: rotations.length === 0 ? (notChosen ? 'pending' : 'skipped') : rotations.some((r) => r.error) ? 'failed' : 'pending',
      count: rotations.filter((r) => r.stagedAt).length,
      detail: rotations.length
        ? 'Staged. Each computer applies its new password at its next check-in; status below is live. Only a confirmation from the agent counts as done.'
        : notChosen ? `${notChosen} computer(s) this person connected to without being shown the password were not rotated.` : undefined,
    });

    // 6. Sessions already open. Managed Secure Access sessions are revoked by
    // the MSA module's own listener (only with MSA_GRANTS=on); a Legacy one
    // cannot be ended by Rem0te, and the case says so rather than claim it.
    await this.events?.emit({ userId: subject.id, customerId: scope, trigger: 'offboarding', actorId: actor.userId, actorIp: actor.ip });
    // 6b. 0.302 (sec.local-admin-offboarding-rotation): the local administrator module's listener (awaited by
    // emit) made a rotation due on every device whose local administrator password this person was shown and
    // can no longer reveal. Read back from its audit rows, so the case says what it did; the plan itself is
    // asked for by that schedule and signed by two approvers, so the step stays pending.
    const laDue = await this.prisma.activityLog.findMany({
      where: { action: 'LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION', resourceId: { not: null }, createdAt: { gte: now }, metadata: { path: ['subjectUserId'], equals: subject.id }, ...(scope ? { customerId: scope } : {}) },
      select: { resourceId: true },
    });
    steps.push({
      key: 'local_admin_rotation', label: 'Local administrator passwords this person was shown', state: laDue.length ? 'pending' : 'skipped', count: laDue.length,
      detail: laDue.length ? `A rotation is due now on ${laDue.length} device(s); each is asked for by the customer's local administrator policy and signed by two approvers. Only the device's confirmation counts as done.` : undefined,
    });
    const legacyOpen = await this.prisma.supportSession.count({
      where: { technicianId: subject.id, status: { in: OPEN_STATUSES }, ...(scope ? { customerId: scope } : {}) },
    });
    steps.push({
      key: 'legacy_sessions', label: 'Legacy sessions already open', state: legacyOpen ? 'pending' : 'skipped', count: legacyOpen,
      detail: legacyOpen ? `${legacyOpen} Legacy session(s) by this person are recorded as open. ${LEGACY_SESSION_WARNING}` : undefined,
    });

    const rec = await this.prisma.offboardingCase.create({
      data: {
        tenantId: actor.tenantId, subjectUserId: subject.id, customerId: scope, startedById: actor.userId,
        steps: { steps, rotations } as unknown as Prisma.InputJsonValue, notes: dto.notes?.slice(0, 1000) ?? null,
      },
    });
    await this.audit.log({
      tenantId: actor.tenantId ?? undefined, customerId: scope ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'OFFBOARDING_STARTED', resource: 'user', resourceId: subject.id,
      meta: { caseId: rec.id, scope: kind, suspended: !!dto.suspendAccount, steps: steps.map((s) => `${s.key}:${s.state}`), rotations: rotations.length },
    });
    return this.get(actor, rec.id);
  }

  // ── Live status ──────────────────────────────────────────────────────────

  async list(actor: ActorContext, businessId?: string) {
    if (actor.technician) throw new ForbiddenException('Switch back to your own customer');
    const where: Prisma.OffboardingCaseWhereInput = actor.isPlatformAdmin
      ? (businessId ? { customerId: businessId } : {})
      : this.acl.isBusinessOwner(actor) ? { customerId: this.acl.requireScope(actor, businessId) }
        : this.acl.hasPlatformPermission(actor, PLATFORM_PERM.TECHNICIANS_MANAGE) ? { customerId: null }
          : { id: '__none__' };
    const rows = await this.prisma.offboardingCase.findMany({ where, orderBy: { startedAt: 'desc' }, take: 100 });
    const users = await this.prisma.user.findMany({ where: { id: { in: rows.map((r) => r.subjectUserId) } }, select: { id: true, email: true } });
    const email = new Map(users.map((u) => [u.id, u.email]));
    return Promise.all(rows.map(async (r) => ({ id: r.id, subjectEmail: email.get(r.subjectUserId) ?? null, businessId: r.customerId, startedAt: r.startedAt, completedAt: r.completedAt, rotation: (await this.rotationStatus(r)).summary })));
  }

  /**
   * Each rotation's live state, from real records only (0.207, §201):
   *
   *   confirmed   the device's acknowledgement (rotationAckAt, or the
   *               ENDPOINT_CREDENTIAL_ROTATED row) at or after this staging;
   *   failed      the staging was refused (error), or the device sent a
   *               confirmation whose digest did not match the staged password
   *               (ENDPOINT_CREDENTIAL_ROTATION_FAILED) and has not
   *               confirmed since;
   *   not_staged  the server could not stage it (held by a remote pause, a
   *               Managed, Linux, macOS or read-only device), with the reason;
   *   pending     staged, perhaps handed to the device, not confirmed;
   *               overdue past 24 hours.
   *
   * `status` is the sentence for it. Nothing says done before the agent's
   * confirmation.
   */
  private async rotationStatus(r: { startedAt: Date; steps: Prisma.JsonValue }) {
    const rotations = ((r.steps as { rotations?: CaseRotation[] })?.rotations ?? []);
    const ids = rotations.filter((x) => x.stagedAt).map((x) => x.endpointId);
    const [nodes, confirmed, refused] = await Promise.all([
      this.prisma.endpoint.findMany({
        where: { id: { in: rotations.map((x) => x.endpointId) } },
        select: {
          id: true, isOnline: true, lastSeenAt: true, platform: true, updateChannel: true, signedSeenAt: true, rustdeskNode: { select: { pendingPasswordAt: true, rotationDeliveredAt: true, rotationAckAt: true } },
          // 0.222 (§217): what the server knows of a Managed computer's permanent password.
          msaManaged: { select: { state: true, legacySecuredAt: true } },
        },
      }),
      this.prisma.activityLog.findMany({
        where: { action: 'ENDPOINT_CREDENTIAL_ROTATED', resourceId: { in: ids }, createdAt: { gte: r.startedAt } },
        select: { resourceId: true, createdAt: true },
      }),
      this.prisma.activityLog.findMany({
        where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED', resourceId: { in: ids }, createdAt: { gte: r.startedAt } },
        select: { resourceId: true, createdAt: true, metadata: true }, orderBy: { createdAt: 'desc' },
      }),
    ]);
    const conf = new Map(confirmed.map((c) => [c.resourceId, c.createdAt]));
    const lastRefusal = new Map<string, { at: Date; reason: string | null }>();
    for (const f of refused) if (f.resourceId && !lastRefusal.has(f.resourceId)) lastRefusal.set(f.resourceId, { at: f.createdAt, reason: ((f.metadata as { reason?: string } | null)?.reason) ?? null });
    const node = new Map(nodes.map((n) => [n.id, n]));
    // 0.210 (§205): a rotation staged on a computer that runs the read-only
    // standard agent (staged before 0.202, or before it was found to be one)
    // is never handed to it: "not delivered", never "pending".
    const undeliverable = await this.updateTrust.undeliverableTo('rotation');
    const items = rotations.map((x) => {
      const n = node.get(x.endpointId);
      // 0.162 (§153): the device's own acknowledgement, kept on the node
      // (rotationAckAt), counts when it is not older than this case's
      // staging; the audit row is the record for acknowledgements before 0.162.
      const ack = n?.rustdeskNode?.rotationAckAt ?? null;
      const staged = x.stagedAt ? new Date(x.stagedAt) : null;
      const at = staged ? (conf.get(x.endpointId) ?? (ack && ack >= staged ? ack : undefined)) : undefined;
      const ev = rotationEvidence(n?.rustdeskNode ?? { pendingPasswordAt: null }, Date.now());
      const refusal = staged ? lastRefusal.get(x.endpointId) : undefined;
      const deviceFailed = !at && !!refusal && refusal.at >= staged!;
      // 0.222 (§217): a row the server can never stage, and a person's attestation of it.
      const unrotatable = !!x.notStaged && Object.prototype.hasOwnProperty.call(UNROTATABLE_ALERT_REASONS, x.notStaged);
      const attested = unrotatable && !!x.attestedAt;
      const state: RotationRowState = x.error ? 'failed' : attested ? 'attested' : x.notStaged ? 'not_staged' : at ? 'confirmed' : deviceFailed ? 'failed'
        : undeliverable(n) ? 'not_delivered' : 'pending';
      const shownBy = x.disclosedAt && Number.isFinite(Date.parse(x.disclosedAt)) ? Date.parse(x.disclosedAt) : r.startedAt.getTime();
      const msa = unrotatable && x.notStaged === 'msa_managed'
        ? msaPasswordKnowledge(n?.msaManaged ? { state: n.msaManaged.state, securedAt: n.msaManaged.legacySecuredAt?.getTime() ?? null } : null, shownBy)
        : null;
      const online = n?.isOnline ?? false;
      const deliveredAt = state === 'pending' || state === 'failed' ? ev.deliveredAt : null;
      const overdue = (state === 'pending' || deviceFailed) && ev.overdue;
      return {
        ...x, state, confirmedAt: at?.toISOString() ?? null,
        deliveredAt, lastAcknowledgedAt: ev.acknowledgedAt, overdue,
        failedAt: deviceFailed ? refusal!.at.toISOString() : null, failReason: deviceFailed ? refusal!.reason : null,
        online, lastSeenAt: n?.lastSeenAt?.toISOString() ?? null,
        unrotatable, canAttest: unrotatable && !attested,
        attestedAt: attested ? x.attestedAt! : null, attestedBy: attested ? x.attestedBy ?? null : null,
        managedSecureAccess: msa ? { stillOpens: msa.knowledge, statement: msa.text } : null,
        note: state === 'pending' ? (online ? 'Waiting for the computer\'s next check-in (every 3 minutes).' : 'The computer is offline. The old password keeps working on it until it comes back and acknowledges the new one.') : undefined,
        status: rotationStatusText({
          state, stagedAt: x.stagedAt, deliveredAt, confirmedAt: at?.toISOString() ?? null,
          failedAt: deviceFailed ? refusal!.at.toISOString() : null, failReason: deviceFailed ? refusal!.reason : null,
          error: x.error ?? null, overdue, online, notStagedText: x.notStagedText ?? null,
          attestedAt: attested ? x.attestedAt! : null, attestedBy: attested ? x.attestedBy ?? null : null,
        }),
      };
    });
    return {
      items,
      summary: {
        total: items.length, confirmed: items.filter((i) => i.state === 'confirmed').length, pending: items.filter((i) => i.state === 'pending').length,
        failed: items.filter((i) => i.state === 'failed').length, notStaged: items.filter((i) => i.state === 'not_staged').length,
        overdue: items.filter((i) => i.overdue).length, offlinePending: items.filter((i) => i.state === 'pending' && !i.online).length,
        notDelivered: items.filter((i) => i.state === 'not_delivered').length,
        attested: items.filter((i) => i.state === 'attested').length,
        awaitingAttestation: items.filter((i) => i.canAttest).length,
      },
    };
  }

  /**
   * 0.207 (§201): the sessions side of a case. Managed Secure Access grants
   * of this person revoked since the case started: each is "ended" only when
   * the agent reported it ended (endedAt), otherwise "waiting for the agent".
   * Legacy sessions recorded open: Rem0te cannot end them, and says so.
   */
  private async sessionStatus(r: { subjectUserId: string; customerId: string | null; startedAt: Date }) {
    const [managed, legacyOpen] = await Promise.all([
      this.prisma.msaGrant.findMany({
        where: { technicianId: r.subjectUserId, revokedAt: { gte: new Date(r.startedAt.getTime() - 60_000) }, ...(r.customerId ? { businessId: r.customerId } : {}) },
        select: { id: true, endpointId: true, revokedAt: true, appliedAt: true, endedAt: true, outcome: true },
        orderBy: { revokedAt: 'asc' }, take: 200,
      }),
      this.prisma.supportSession.count({ where: { technicianId: r.subjectUserId, status: { in: OPEN_STATUSES }, ...(r.customerId ? { customerId: r.customerId } : {}) } }),
    ]);
    return {
      managed: managed.map((g) => ({
        grantId: g.id, endpointId: g.endpointId, revokedAt: g.revokedAt?.toISOString() ?? null,
        endedConfirmedAt: g.endedAt?.toISOString() ?? null,
        state: g.endedAt ? 'ended_confirmed' : g.appliedAt ? 'revoked_waiting_for_agent' : 'revoked_before_applied',
        status: g.endedAt
          ? `Ended on the device: the agent reported it ended at ${g.endedAt.toISOString()}${g.outcome ? ` (${g.outcome})` : ''}.`
          : g.appliedAt
            ? 'Revoked; waiting for the agent to report that it ended. Not ended until it does (offline, it ends at the session limit).'
            : 'Revoked before the agent applied it: no session was opened with it.',
      })),
      legacy: {
        recordedOpen: legacyOpen,
        warning: LEGACY_SESSION_WARNING,
      },
      managedNote: MANAGED_SESSION_NOTE,
    };
  }

  async get(actor: ActorContext, id: string) {
    const r = await this.prisma.offboardingCase.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Offboarding case not found');
    const allowed = actor.isPlatformAdmin
      || (r.customerId && this.acl.isBusinessOwner(actor) && !actor.technician && actor.businessId === r.customerId)
      || (!r.customerId && this.acl.hasPlatformPermission(actor, PLATFORM_PERM.TECHNICIANS_MANAGE));
    if (!allowed) throw new NotFoundException('Offboarding case not found');
    const subject = await this.prisma.user.findUnique({ where: { id: r.subjectUserId }, select: { id: true, email: true, status: true } });
    const rot = await this.rotationStatus(r);
    const sessions = await this.sessionStatus(r);
    const steps = ((r.steps as { steps?: OffboardingStep[] })?.steps ?? []).map((s) => {
      if (s.key === 'rotation' && rot.items.length) {
        return { ...s, state: (rot.summary.failed ? 'failed' : rot.summary.pending || rot.summary.notStaged || rot.summary.notDelivered ? 'pending' : 'done') as StepState };
      }
      // Live: a Legacy session still recorded open keeps the warning up. A
      // record that closed is not proof the RustDesk connection ended.
      if (s.key === 'legacy_sessions') {
        return sessions.legacy.recordedOpen
          ? { ...s, state: 'pending' as StepState, count: sessions.legacy.recordedOpen }
          : { ...s, state: (s.state === 'skipped' ? 'skipped' : 'done') as StepState, count: 0, detail: s.state === 'skipped' ? s.detail : 'No Legacy session by this person is recorded as open now. That is Rem0te\'s record, not proof the RustDesk connection ended.' };
      }
      return s;
    });
    if (!r.completedAt && steps.every((s) => s.state === 'done' || s.state === 'skipped')) {
      await this.prisma.offboardingCase.updateMany({ where: { id, completedAt: null }, data: { completedAt: new Date() } });
    }
    const automatic = ((r.steps as { automatic?: { trigger?: string } })?.automatic) ?? null;
    return { id: r.id, subject, businessId: r.customerId, startedAt: r.startedAt, completedAt: r.completedAt, notes: r.notes, automatic, steps, rotations: rot.items, rotationSummary: rot.summary, sessions };
  }

  /**
   * Every computer with a staged rotation that its endpoint has not
   * acknowledged, among the computers this person can see.
   *
   * 0.162 (§153): through endpointVisibilityWhere. Until 0.162 it was scoped
   * to the business only, so a Business User or a technician could read the
   * names of computers they cannot see. Each row carries the durable
   * evidence (handed to the device, last acknowledgement, overdue), and
   * `overdue` narrows to the overdue ones: the read the work queue's
   * overdue-rotation cause is built on (0.165).
   *
   * 0.205 (§199): `overdue` is decided in the database, before the limit.
   * It was decided after reading the first 1000 pending rotations by name,
   * so 1000 pending ones that were not yet overdue hid every overdue one
   * after them from the work queue. The oldest overdue come first.
   */
  async unresolvedRotations(actor: ActorContext, businessId?: string, opts: { overdue?: boolean } = {}) {
    const now = Date.now();
    const pendingAt = opts.overdue ? { not: null, lt: new Date(now - ROTATION_OVERDUE_HOURS * 3_600_000) } : { not: null };
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, businessId), { status: { not: 'ARCHIVED' }, rustdeskNode: { pendingPasswordAt: pendingAt } }] },
      select: {
        id: true, name: true, customerId: true, isOnline: true, lastSeenAt: true, customer: { select: { name: true } },
        platform: true, updateChannel: true, signedSeenAt: true,
        rustdeskNode: { select: { pendingPasswordAt: true, rotationRequestedAt: true, rotationDeliveredAt: true, rotationAckAt: true, passwordDisclosedAt: true } },
      },
      orderBy: opts.overdue ? [{ rustdeskNode: { pendingPasswordAt: 'asc' } }, { id: 'asc' }] : { name: 'asc' },
      take: 1000,
    });
    // 0.210 (§205): still listed (the old password is still valid there, and
    // stays overdue), but labelled: it is never handed to a standard agent.
    const undeliverable = await this.updateTrust.undeliverableTo('rotation');
    return rows.map((e) => {
      const ev = rotationEvidence(e.rustdeskNode!, now);
      const notDelivered = undeliverable(e);
      return {
        endpointId: e.id, name: e.name, businessId: e.customerId, businessName: e.customer?.name ?? null, online: e.isOnline,
        lastSeenAt: e.lastSeenAt?.toISOString() ?? null, stagedAt: ev.stagedAt!,
        state: ev.state, deliveredAt: ev.deliveredAt, lastAcknowledgedAt: ev.acknowledgedAt, overdue: ev.overdue, overdueSince: ev.overdueSince,
        notDelivered, text: notDelivered ? `${NOT_DELIVERED_STANDARD_TEXT} The old password keeps working on it.` : ev.text,
      };
    }).filter((r) => !opts.overdue || r.overdue);
  }

  /**
   * Rotations after use the sweep gave up on (0.205, §199): a staging that
   * failed ROTATE_AFTER_USE_MAX_ATTEMPTS times, on a computer whose permanent
   * password is still not rotated since it was handed out (none staged, no
   * acknowledgement since). Among the computers this person can see, the
   * oldest first, decided in the database before the limit. The work queue
   * reports each one as an overdue rotation.
   */
  async failedAutoRotations(actor: ActorContext, businessId?: string) {
    const node = this.prisma.rustdeskNode.fields;
    const rows = await this.prisma.rotateAfterUseJob.findMany({
      where: {
        state: 'failed',
        endpoint: { AND: [this.acl.endpointVisibilityWhere(actor, businessId), { status: { not: 'ARCHIVED' } }] },
        node: { pendingPassword: null, passwordDisclosedAt: { not: null }, OR: [{ rotationAckAt: null }, { rotationAckAt: { lt: node.passwordDisclosedAt } }] },
      },
      select: { endpointId: true, disclosedAt: true, attempts: true, lastAttemptAt: true },
      orderBy: [{ lastAttemptAt: 'asc' }, { nodeId: 'asc' }],
      take: 1000,
    });
    return rows.map((r) => ({ endpointId: r.endpointId, disclosedAt: r.disclosedAt.toISOString(), attempts: r.attempts, lastAttemptAt: r.lastAttemptAt?.toISOString() ?? null }));
  }

  // ── Previously disclosed credentials (0.162, §153) ──────────────────────

  /**
   * Computers this person can see whose permanent password was handed out
   * since their last acknowledged rotation, with the evidence. Read-only.
   */
  async disclosedCredentials(actor: ActorContext, businessId?: string) {
    if (actor.technician) throw new ForbiddenException('Switch back to your own customer');
    const now = Date.now();
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, businessId), { status: { not: 'ARCHIVED' }, rustdeskNode: { passwordDisclosedAt: { not: null } } }] },
      select: {
        id: true, name: true, customerId: true, isOnline: true, lastSeenAt: true, customer: { select: { name: true } },
        platform: true, updateChannel: true, signedSeenAt: true,
        rustdeskNode: { select: { agentSecretHash: true, pendingPasswordAt: true, rotationRequestedAt: true, rotationDeliveredAt: true, rotationAckAt: true, passwordDisclosedAt: true } },
      },
      orderBy: { name: 'asc' },
      take: 1000,
    });
    const undeliverable = await this.updateTrust.undeliverableTo('rotation');
    const items = rows.map((e) => {
      const n = e.rustdeskNode!;
      const ev = rotationEvidence(n, now);
      return {
        endpointId: e.id, name: e.name, businessId: e.customerId, businessName: e.customer?.name ?? null,
        online: e.isOnline, lastSeenAt: e.lastSeenAt?.toISOString() ?? null,
        disclosedAt: ev.disclosedAt, lastAcknowledgedAt: ev.acknowledgedAt, state: ev.state, pending: ev.pending, overdue: ev.overdue,
        needsRotation: needsRotation(n), canRotate: !!n.agentSecretHash && !undeliverable(e),
        // 0.210 (§205): exposed, and not rotatable from here until migrated.
        standardAgent: undeliverable(e), notDeliveredText: undeliverable(e) ? NOT_DELIVERED_STANDARD_TEXT : null,
      };
    }).filter((i) => i.needsRotation || i.pending);
    return {
      items,
      needsRotation: items.filter((i) => i.needsRotation && !i.standardAgent).length,
      notDeliverable: items.filter((i) => i.standardAgent).length,
      max: BULK_ROTATE_MAX,
    };
  }

  /**
   * 0.222 (§217, sec.rotation-notify-unrotatable): a person attests that the
   * permanent password of a computer the server can never rotate (Linux,
   * macOS, Managed Secure Access: UNROTATABLE_ALERT_REASONS), recorded as not
   * staged on this case, was changed on the device. In order: not a
   * technician context, computers:edit, the case visible to this person (as
   * `get`), the computer among those they can see, the row attestable (not
   * staged for one of those reasons, not attested yet), then `assertFresh`
   * naming credential.attest, then ENDPOINT_PASSWORD_CHANGE_ATTESTED with
   * logOrFail, and only then the attestation (who, when) written on this
   * case's row and on every other open case's unattested row for the same
   * computer: one change on the device answers every revocation before it.
   * The Credential rotation alert clears on the monitor's next pass because
   * the row no longer counts. Nothing here says the server rotated or
   * verified anything: it records a person's word.
   */
  async attestPasswordChanged(actor: ActorContext, caseId: string, endpointId: string, freshMethod: string | null) {
    if (actor.technician) throw new ForbiddenException('Switch back to your own customer');
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    const r = await this.prisma.offboardingCase.findUnique({ where: { id: caseId } });
    const allowed = !!r && (actor.isPlatformAdmin
      || (!!r.customerId && this.acl.isBusinessOwner(actor) && actor.businessId === r.customerId)
      || (!r.customerId && this.acl.hasPlatformPermission(actor, PLATFORM_PERM.TECHNICIANS_MANAGE)));
    if (!r || !allowed) throw new NotFoundException('Offboarding case not found');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [{ id: endpointId }, this.acl.endpointVisibilityWhere(actor, r.customerId ?? undefined)] },
      select: { id: true, name: true, tenantId: true, customerId: true },
    });
    if (!ep) throw new NotFoundException('Device not found');
    const rows = ((r.steps as { rotations?: CaseRotation[] } | null)?.rotations ?? []);
    const row = rows.find((x) => x.endpointId === ep.id);
    const attestable = (x: CaseRotation | undefined) => !!x && !x.stagedAt && !!x.notStaged && Object.prototype.hasOwnProperty.call(UNROTATABLE_ALERT_REASONS, x.notStaged);
    if (!attestable(row)) {
      throw new ConflictException({ code: 'NOT_ATTESTABLE', message: 'Only a device the server cannot rotate (Linux, macOS or Managed Secure Access), recorded as not staged on this case, can be attested here.' });
    }
    if (row!.attestedAt) {
      throw new ConflictException({ code: 'ALREADY_ATTESTED', message: `Already attested by ${row!.attestedBy ?? 'a person'} at ${row!.attestedAt}.` });
    }
    assertFresh(freshMethod, { action: 'credential.attest', message: 'This records, under your name, that the password was changed on the device. Confirm it is you.' });
    const me = await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { email: true } });
    const by = me?.email ?? actor.userId;
    const at = new Date();
    // Every open case with an unattested row for this computer (this one included).
    const open = await this.prisma.offboardingCase.findMany({ where: { completedAt: null, customerId: r.customerId }, select: { id: true, steps: true }, orderBy: { startedAt: 'desc' }, take: 200 });
    const caseIds = [r.id, ...open.filter((c) => c.id !== r.id && ((c.steps as { rotations?: CaseRotation[] } | null)?.rotations ?? []).some((x) => x.endpointId === ep.id && attestable(x) && !x.attestedAt)).map((c) => c.id)];
    await this.audit.logOrFail({
      tenantId: ep.tenantId ?? actor.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_PASSWORD_CHANGE_ATTESTED', resource: 'endpoint', resourceId: ep.id,
      meta: { caseIds, reason: row!.notStaged, attestedBy: by, subjectUserId: r.subjectUserId, verifiedByServer: false },
    });
    for (const id of caseIds) {
      // A conditional write: the row is changed only on the steps this read saw.
      for (let attempt = 0; attempt < 3; attempt++) {
        const cur = id === r.id && attempt === 0 ? r : await this.prisma.offboardingCase.findUnique({ where: { id } });
        if (!cur) break;
        const steps = (cur.steps ?? {}) as { rotations?: CaseRotation[] } & Record<string, unknown>;
        const next = (steps.rotations ?? []).map((x) => (x.endpointId === ep.id && attestable(x) && !x.attestedAt
          ? { ...x, attestedAt: at.toISOString(), attestedById: actor.userId, attestedBy: by } : x));
        const w = await this.prisma.offboardingCase.updateMany({
          where: { id, steps: { equals: cur.steps as Prisma.InputJsonValue } },
          data: { steps: { ...steps, rotations: next } as unknown as Prisma.InputJsonValue },
        });
        if (w.count === 1) break;
      }
    }
    return this.get(actor, r.id);
  }

  /**
   * Rotate previously disclosed credentials, in one request. In order:
   * computers:edit, not a technician context, the candidates among the
   * computers this person can see (disclosed since their last acknowledged
   * rotation, none pending, a device secret), at most BULK_ROTATE_MAX, then
   * `assertFresh` naming credential.rotate, then
   * CREDENTIALS_BULK_ROTATION_REQUESTED with logOrFail, then each one through
   * rotateCredential — every per-computer check and audit row unchanged.
   */
  async rotateDisclosed(actor: ActorContext, dto: { businessId?: string; endpointIds?: string[] }, freshMethod: string | null) {
    if (actor.technician) throw new ForbiddenException('Switch back to your own customer');
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    const scope = this.acl.resolveScope(actor, dto.businessId);
    const named = dto.endpointIds?.length ? [...new Set(dto.endpointIds)] : null;
    if (named && named.length > BULK_ROTATE_MAX) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `At most ${BULK_ROTATE_MAX} devices in one request.` });
    }
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, scope), { status: { not: 'ARCHIVED' }, ...(named ? { id: { in: named } } : {}), rustdeskNode: { passwordDisclosedAt: { not: null }, pendingPasswordAt: null, agentSecretHash: { not: null } } }] },
      select: { id: true, name: true, platform: true, updateChannel: true, signedSeenAt: true, rustdeskNode: { select: { pendingPasswordAt: true, rotationAckAt: true, passwordDisclosedAt: true } } },
      orderBy: { name: 'asc' },
      take: 1000,
    });
    const disclosed = rows.filter((r) => needsRotation(r.rustdeskNode!));
    if (named && disclosed.length !== named.length) {
      throw new BadRequestException({ code: 'NOT_DISCLOSED', message: 'Only devices you can see whose password was handed out since their last acknowledged rotation, with none pending, can be rotated here.' });
    }
    // 0.210 (§205): a read-only standard agent is handed no rotation, so none
    // is staged for it. Each is named in the answer as not delivered, and
    // stays listed as not rotated since: its password is still the one that
    // was handed out.
    const undeliverable = await this.updateTrust.undeliverableTo('rotation');
    const notDelivered = disclosed.filter((r) => undeliverable(r))
      .map((r) => ({ endpointId: r.id, name: r.name, staged: false, notDelivered: true, reason: NOT_DELIVERED_STANDARD, error: NOT_DELIVERED_STANDARD_TEXT }));
    const candidates = disclosed.filter((r) => !undeliverable(r));
    const chosen = candidates.slice(0, BULK_ROTATE_MAX);
    if (!chosen.length) return { requested: 0, staged: 0, remaining: 0, notDelivered: notDelivered.length, results: notDelivered };

    assertFresh(freshMethod, { action: 'credential.rotate', message: 'This stages a new RustDesk password on every device listed. Confirm it is you.' });
    await this.audit.logOrFail({
      tenantId: actor.tenantId ?? undefined, customerId: scope ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'CREDENTIALS_BULK_ROTATION_REQUESTED', resource: 'endpoint', resourceId: chosen[0].id,
      meta: { count: chosen.length, endpointIds: chosen.map((c) => c.id) },
    });
    const results: { endpointId: string; name: string; staged: boolean; error?: string }[] = [];
    for (const c of chosen) {
      try {
        await this.endpoints.rotateCredential(actor, c.id);
        results.push({ endpointId: c.id, name: c.name, staged: true });
      } catch (e) {
        results.push({ endpointId: c.id, name: c.name, staged: false, error: (e as Error).message });
      }
    }
    return {
      requested: chosen.length, staged: results.filter((r) => r.staged).length, remaining: candidates.length - chosen.length,
      notDelivered: notDelivered.length, results: [...results, ...notDelivered],
    };
  }
}
