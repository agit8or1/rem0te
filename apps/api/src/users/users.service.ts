import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import * as argon2 from 'argon2';
import { Prisma, RoleType } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessRevocationEvents } from '../offboarding/access-revocation-events';
import { revocationInstant } from '../auth/session-revocation';
import { policyRefusal } from '../auth/password-policy';
import { passwordPolicyForUser } from '../auth/password-policy-read';
import { normalizeUsername, usernameRefusal } from '../auth/username';
import { assertUsernameFree, usernameTaken } from '../auth/username-store';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { accessLevelLabel, DEFAULT_BUSINESS_USER_CAPABILITIES, effectiveCapabilities, isOwnerRole, sanitizeCapabilities } from '../rbac/capabilities';
import { reachCapabilitiesLost } from '../offboarding/access-loss';

/**
 * People.
 *
 * There are only three levels, so there is no priority ladder any more —
 * "may I act on this person" is one question, answered by
 * AccessControlService.assertMayManage():
 *
 *   • a Platform Admin may act on anyone
 *   • a Business Owner may act on Business Users in their own business,
 *     except (0.183, §173) one whose account holds authority outside it:
 *     technician work, platform permissions or another customer
 *   • nobody else may act on anyone
 */
@Injectable()
export class UsersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
  ) {}

  // ── Read ──────────────────────────────────────────────────────────────────

  /** Members of the caller's business; every business for a Platform Admin. */
  /**
   * The memberships this caller may list. Shared by GET /users and global
   * search (SearchService); both gate on users:view.
   */
  memberWhere(actor: ActorContext, businessId?: string): Prisma.MembershipWhereInput {
    const scope = this.acl.resolveScope(actor, businessId);
    return { ...(scope ? { customerId: scope } : {}) };
  }

  async listMembers(actor: ActorContext, businessId?: string) {
    const rows = await this.prisma.membership.findMany({
      where: this.memberWhere(actor, businessId),
      include: {
        user: {
          select: {
            id: true, email: true, username: true, firstName: true, lastName: true,
            status: true, createdAt: true, isPlatformAdmin: true,
            phone: true, jobTitle: true,
            address: true, city: true, state: true, country: true, postalCode: true, timeZone: true,
            mfaMethods: { where: { type: 'TOTP', isActive: true }, select: { id: true } },
          },
        },
        role: { select: { id: true, name: true, type: true } },
        customer: { select: { id: true, name: true } },
      },
      orderBy: { createdAt: 'asc' },
    });

    return rows.map((m) => ({
      ...m,
      business: m.customer,
      accessLevel: accessLevelLabel({
        isPlatformAdmin: m.user.isPlatformAdmin,
        roleType: m.role.type,
      }),
      capabilities: m.capabilities,
    }));
  }

  // ── Profile ───────────────────────────────────────────────────────────────

  async updateProfile(
    actor: ActorContext,
    userId: string,
    data: {
      firstName?: string; lastName?: string; email?: string;
      phone?: string; jobTitle?: string;
      address?: string; city?: string; state?: string; country?: string; postalCode?: string;
      timeZone?: string;
    },
  ) {
    const membership = await this.acl.assertUserInScope(actor, userId);
    if (actor.userId !== userId) {
      await this.acl.assertMayManage(actor, {
        roleType: membership.role.type,
        isPlatformAdmin: membership.user.isPlatformAdmin,
        userId,
      });
    }

    if (data.email) {
      const clash = await this.prisma.user.findFirst({
        where: { email: data.email.toLowerCase(), NOT: { id: userId } },
      });
      if (clash) throw new BadRequestException('Email already in use');
      // 0.323 (§343): nor another account's username, which sign-in reads first.
      if (await this.prisma.user.findFirst({ where: { username: data.email.toLowerCase(), NOT: { id: userId } }, select: { id: true } })) {
        throw new BadRequestException('Email already in use');
      }
    }

    const updated = await this.prisma.user.update({
      where: { id: userId },
      data: {
        ...(data.firstName  !== undefined && { firstName:  data.firstName }),
        ...(data.lastName   !== undefined && { lastName:   data.lastName  }),
        ...(data.email      !== undefined && { email:      data.email.toLowerCase() }),
        ...(data.phone      !== undefined && { phone:      data.phone || null }),
        ...(data.jobTitle   !== undefined && { jobTitle:   data.jobTitle || null }),
        ...(data.address    !== undefined && { address:    data.address || null }),
        ...(data.city       !== undefined && { city:       data.city || null }),
        ...(data.state      !== undefined && { state:      data.state || null }),
        ...(data.country    !== undefined && { country:    data.country || null }),
        ...(data.postalCode !== undefined && { postalCode: data.postalCode || null }),
        ...(data.timeZone   !== undefined && { timeZone:   data.timeZone || null }),
      },
      select: {
        id: true, email: true, username: true, firstName: true, lastName: true, status: true,
        phone: true, jobTitle: true,
        address: true, city: true, state: true, country: true, postalCode: true, timeZone: true,
      },
    });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_UPDATED', resource: 'user', resourceId: userId,
      meta: { fields: Object.keys(data) },
    });
    return updated;
  }

  // ── Credentials ───────────────────────────────────────────────────────────

  async resetPassword(actor: ActorContext, userId: string, newPassword: string) {
    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    // 0.178 (§168): the person's own tenant rule, through password-policy.ts.
    const refusal = policyRefusal(newPassword, await passwordPolicyForUser(this.prisma, userId));
    if (refusal) throw new BadRequestException(refusal);

    const passwordHash = await argon2.hash(newPassword);
    await this.prisma.user.update({
      where: { id: userId },
      // A reset is usually because the password is believed known to someone
      // else, so their sessions end with it.
      data: { passwordHash, status: 'ACTIVE', sessionsValidAfter: revocationInstant() },
    });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'PASSWORD_CHANGED', resource: 'user', resourceId: userId,
      meta: { adminReset: true },
    });
    return { success: true };
  }

  async resetMfa(actor: ActorContext, userId: string) {
    // Not for your own account: this switches MFA off without a code, so a
    // stolen session could use it to downgrade the account it is in. Turning
    // off your own MFA goes through DELETE /mfa/totp, which takes a code.
    if (actor.userId === userId) {
      throw new ForbiddenException('Turn off your own two-factor authentication from your account page, with a current code.');
    }
    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    await this.prisma.userMfaMethod.updateMany({
      where: { userId, type: 'TOTP' },
      data: { isActive: false },
    });
    await this.prisma.user.update({ where: { id: userId }, data: { sessionsValidAfter: revocationInstant() } });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'MFA_RESET', resource: 'user', resourceId: userId,
      meta: { email: membership.user.email, adminReset: true },
    });
    return { success: true };
  }

  // ── Status ────────────────────────────────────────────────────────────────

  async suspend(actor: ActorContext, userId: string) {
    if (actor.userId === userId) throw new ForbiddenException('You cannot suspend your own account');

    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    // 0.186 (§176, R08): suspension ends every session and with it every
    // step-up proof, so re-activating the account brings neither back.
    await this.prisma.user.update({ where: { id: userId }, data: { status: 'SUSPENDED', sessionsValidAfter: revocationInstant() } });
    await this.prisma.membership.update({ where: { id: membership.id }, data: { isActive: false } });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_SUSPENDED', resource: 'user', resourceId: userId,
      meta: { email: membership.user.email },
    });
    // 0.207 (§201): stage rotations on every device whose password they were shown.
    await this.revocations?.emit({ userId, customerId: null, trigger: 'user_suspended', actorId: actor.userId, actorIp: actor.ip });
    return { success: true };
  }

  async activate(actor: ActorContext, userId: string) {
    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    await this.prisma.user.update({ where: { id: userId }, data: { status: 'ACTIVE' } });
    await this.prisma.membership.update({ where: { id: membership.id }, data: { isActive: true } });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_UPDATED', resource: 'user', resourceId: userId,
      meta: { email: membership.user.email, action: 'activated' },
    });
    return { success: true };
  }

  // ── Level ─────────────────────────────────────────────────────────────────

  /**
   * Move someone between the two business levels.
   *
   * Only a Platform Admin can make someone a Business Owner — that is the
   * boundary a Business Owner must not be able to widen, in either direction,
   * for themselves or anyone else.
   */
  async setLevel(actor: ActorContext, userId: string, level: 'BUSINESS_OWNER' | 'BUSINESS_USER') {
    if (actor.userId === userId) throw new ForbiddenException('You cannot change your own access level');

    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    if (level === 'BUSINESS_OWNER' && !actor.isPlatformAdmin) {
      throw new ForbiddenException('Only a Platform Admin can promote someone to Business Owner');
    }

    const role = await this.prisma.role.findFirst({
      where: { tenantId: membership.tenantId, type: level as RoleType },
      select: { id: true, name: true, type: true },
    });
    if (!role) throw new BadRequestException(`System role ${level} is missing — re-run the seed`);

    const updated = await this.prisma.membership.update({
      where: { id: membership.id },
      data: {
        roleId: role.id,
        // An owner's capabilities are implicit; a demoted owner drops back to
        // the safe default rather than inheriting a blank (= no access) set.
        capabilities: level === 'BUSINESS_OWNER' ? [] : DEFAULT_BUSINESS_USER_CAPABILITIES,
      },
      include: {
        user: { select: { id: true, email: true } },
        role: { select: { id: true, name: true, type: true } },
      },
    });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ROLE_CHANGED', resource: 'membership', resourceId: membership.id,
      meta: { userId, from: membership.role.type, to: level },
    });
    // 0.230 (§201): an owner reaches every computer of the customer; demoted,
    // only what a Business User's grants reach. Setting a Business User's
    // level again resets their capabilities to the default, which can narrow
    // them too. A promotion, or a reset that loses nothing, emits nothing.
    if (membership.customerId) {
      const demoted = isOwnerRole(membership.role.type) && !isOwnerRole(updated.role.type);
      const lost = reachCapabilitiesLost(
        effectiveCapabilities({ roleType: membership.role.type, capabilities: membership.capabilities }),
        effectiveCapabilities({ roleType: updated.role.type, capabilities: updated.capabilities }),
      );
      if (demoted || lost.length) {
        await this.revocations?.emit({ userId, customerId: membership.customerId, trigger: demoted ? 'owner_demoted' : 'capabilities_narrowed', actorId: actor.userId, actorIp: actor.ip });
      }
    }
    return updated;
  }

  /** Set a Business User's capabilities. */
  async setCapabilities(actor: ActorContext, userId: string, capabilities: string[]) {
    if (actor.userId === userId) {
      throw new ForbiddenException('You cannot change your own permissions');
    }

    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    if (membership.role.type === RoleType.BUSINESS_OWNER) {
      throw new BadRequestException(
        'A Business Owner already holds every customer permission — permissions apply to Business Users.',
      );
    }

    const clean = sanitizeCapabilities(capabilities);
    const updated = await this.prisma.membership.update({
      where: { id: membership.id },
      data: { capabilities: clean },
      select: { id: true, capabilities: true },
    });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_CAPABILITIES_UPDATED', resource: 'membership', resourceId: membership.id,
      meta: { userId, from: membership.capabilities, to: clean },
    });
    // 0.230 (§201): a reach capability gone narrows what they reach here.
    if (membership.customerId && reachCapabilitiesLost(
      effectiveCapabilities({ roleType: membership.role.type, capabilities: membership.capabilities }),
      effectiveCapabilities({ roleType: membership.role.type, capabilities: clean }),
    ).length) {
      await this.revocations?.emit({ userId, customerId: membership.customerId, trigger: 'capabilities_narrowed', actorId: actor.userId, actorIp: actor.ip });
    }
    return updated;
  }

  /** Move someone into a different business. Platform Admin only. */
  async setBusiness(actor: ActorContext, userId: string, businessId: string | null) {
    this.acl.assertPlatformAdmin(actor);

    const membership = await this.prisma.membership.findFirst({
      where: { userId },
      select: { id: true, tenantId: true, customerId: true },
    });
    if (!membership) throw new NotFoundException('That user has no membership');

    if (businessId) {
      const business = await this.prisma.customer.findUnique({
        where: { id: businessId }, select: { id: true, tenantId: true },
      });
      if (!business) throw new NotFoundException('Business not found');
    }

    // Standing per-computer grants belong to the old business. Moving someone
    // without clearing them would carry access across the boundary.
    if (membership.customerId && membership.customerId !== businessId) {
      await this.prisma.computerAccess.deleteMany({
        where: { userId, endpoint: { customerId: membership.customerId } },
      });
    }

    await this.prisma.membership.update({
      where: { id: membership.id },
      data: { customerId: businessId },
    });

    await this.audit.log({
      tenantId: membership.tenantId, customerId: businessId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_UPDATED', resource: 'membership', resourceId: membership.id,
      meta: { userId, movedFrom: membership.customerId, movedTo: businessId },
    });
    // 0.207 (§201): the old customer's devices are no longer theirs.
    if (membership.customerId && membership.customerId !== businessId) {
      await this.revocations?.emit({ userId, customerId: membership.customerId, trigger: 'user_moved', actorId: actor.userId, actorIp: actor.ip });
    }
    return { success: true, businessId };
  }

  // ── Removal ───────────────────────────────────────────────────────────────

  async remove(actor: ActorContext, userId: string) {
    if (actor.userId === userId) throw new ForbiddenException('You cannot remove your own account');

    const membership = await this.acl.assertUserInScope(actor, userId);
    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId,
    });

    // 0.183 (§173): only this business's per-computer grants; a grant on
    // another customer's computer is not this business's to take away.
    await this.prisma.computerAccess.deleteMany({
      where: { userId, ...(membership.customerId ? { endpoint: { customerId: membership.customerId } } : {}) },
    });
    await this.prisma.membership.delete({ where: { id: membership.id } });

    const remaining = await this.prisma.membership.count({ where: { userId } });
    if (remaining === 0 && !membership.user.isPlatformAdmin) {
      await this.prisma.user.update({ where: { id: userId }, data: { status: 'DELETED' } });
    }

    await this.audit.log({
      tenantId: membership.tenantId, customerId: membership.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_DELETED', resource: 'membership', resourceId: membership.id,
      meta: { email: membership.user.email },
    });
    // 0.207 (§201): every customer if the account went with it, else this one.
    await this.revocations?.emit({
      userId, customerId: remaining === 0 && !membership.user.isPlatformAdmin ? null : membership.customerId,
      trigger: 'user_removed', actorId: actor.userId, actorIp: actor.ip,
    });
    return { success: true };
  }

  // ── Platform admins ───────────────────────────────────────────────────────

  async listPlatformAdmins(actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return this.prisma.user.findMany({
      where: { isPlatformAdmin: true },
      select: {
        id: true, email: true, username: true, firstName: true, lastName: true,
        status: true, createdAt: true,
        // 0.59: whether this admin is a break-glass account (SsoIdentityService sets it).
        breakGlass: true,
        mfaMethods: { where: { type: 'TOTP', isActive: true }, select: { id: true } },
      },
      orderBy: { createdAt: 'asc' },
    });
  }

  async setPlatformAdmin(actor: ActorContext, targetUserId: string, enabled: boolean) {
    this.acl.assertPlatformAdmin(actor);

    if (actor.userId === targetUserId && !enabled) {
      throw new ForbiddenException('You cannot revoke your own Platform Admin access');
    }
    if (!enabled) {
      // Never leave the platform without an operator.
      const remaining = await this.prisma.user.count({
        where: { isPlatformAdmin: true, status: 'ACTIVE', NOT: { id: targetUserId } },
      });
      if (remaining === 0) {
        throw new BadRequestException('There must be at least one active Platform Admin');
      }
    }

    const user = await this.prisma.user.findUnique({ where: { id: targetUserId } });
    if (!user) throw new NotFoundException('User not found');
    // 0.59: a break-glass account is a Platform Admin by definition (0080's CHECK).
    if (!enabled && user.breakGlass) {
      throw new BadRequestException('This is a break-glass account. Clear break-glass under Security → Single sign-on first.');
    }

    const updated = await this.prisma.user.update({
      where: { id: targetUserId },
      data: { isPlatformAdmin: enabled },
      select: { id: true, email: true, firstName: true, lastName: true, isPlatformAdmin: true },
    });

    await this.audit.log({
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_UPDATED', resource: 'user', resourceId: targetUserId,
      meta: { setPlatformAdmin: enabled, email: user.email },
    });
    // 0.230 (§201): a Platform Admin reaches every computer of every
    // customer; without it, only what their own membership and assignments
    // reach. Every customer, so the listeners decide computer by computer.
    if (user.isPlatformAdmin && !enabled) {
      await this.revocations?.emit({ userId: targetUserId, customerId: null, trigger: 'platform_admin_removed', actorId: actor.userId, actorIp: actor.ip });
    }
    return updated;
  }

  /**
   * Look a person up by email so an admin can add an existing account rather
   * than creating a duplicate. Platform Admin only — for anyone else this
   * would be an oracle for which addresses have Rem0te accounts.
   */
  async findUserByEmail(actor: ActorContext, email: string) {
    this.acl.assertPlatformAdmin(actor);
    return this.prisma.user.findUnique({
      where: { email: email.toLowerCase() },
      select: {
        id: true, email: true, username: true, firstName: true, lastName: true,
        status: true, isPlatformAdmin: true,
        memberships: { select: { customer: { select: { id: true, name: true } } } },
      },
    });
  }

  // ── Sign-in name ──────────────────────────────────────────────────────────

  /**
   * A Platform Admin sets any account's username (0.323, §343). The
   * controller has already asked `permissions.change`. The name is checked
   * against username.ts's rule and stored lowercased; one another account
   * holds, or that is another account's email, is refused (USERNAME_TAKEN),
   * and the unique index refuses the same under a race. Audited
   * USER_USERNAME_CHANGED with the old and new names. Sessions are untouched:
   * a token names the account by id, never by its name.
   */
  async setUsername(actor: ActorContext, userId: string, raw: string) {
    this.acl.assertPlatformAdmin(actor);
    const refusal = usernameRefusal(raw);
    if (refusal) throw new BadRequestException(refusal);
    const to = normalizeUsername(raw);
    const user = await this.prisma.user.findUnique({ where: { id: userId }, select: { id: true, username: true, status: true } });
    if (!user || user.status === 'DELETED') throw new NotFoundException('User not found');
    if (user.username === to) return { id: user.id, username: to };
    await assertUsernameFree(this.prisma, to, userId);
    const updated = await this.prisma.user.update({ where: { id: userId }, data: { username: to }, select: { id: true, username: true } })
      .catch((e: unknown) => { throw usernameTaken(e); });
    await this.audit.log({
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_USERNAME_CHANGED', resource: 'user', resourceId: userId,
      meta: { from: user.username, to, byAdmin: true },
    });
    return updated;
  }

  // ── Self ──────────────────────────────────────────────────────────────────

  async getMfaStatus(userId: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        mfaMethods: {
          where: { type: 'TOTP', isActive: true },
          select: { id: true, createdAt: true },
        },
      },
    });
    if (!user) throw new NotFoundException('User not found');
    return {
      mfaEnabled: user.mfaMethods.length > 0,
      enrolledAt: user.mfaMethods[0]?.createdAt ?? null,
    };
  }
}
