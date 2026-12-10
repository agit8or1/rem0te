import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, RoleType } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import {
  Capability,
  effectiveCapabilities,
  isOwnerRole,
} from './capabilities';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import type { TechnicianContext } from './actor-resolver.service';
import { computerAccessActive } from './technician-access.service';
import { PLATFORM_PERM, type PlatformPermission } from './platform-permissions';
import { capabilitiesForScopes, isMachine, type MachinePrincipal } from '../apikeys/machine-principal';
import { refuseMachine } from '../common/machine-context';

/**
 * The resolved identity of whoever is making the request, plus the business
 * they are allowed to touch. Built once per request by the `@Actor()`
 * decorator and threaded through the services.
 */
export interface ActorContext {
  userId: string;
  email: string;
  tenantId: string | null;
  /**
   * The business (Customer id) this actor belongs to.
   * `null` for a Platform Admin who has not narrowed to a specific business.
   */
  businessId: string | null;
  isPlatformAdmin: boolean;
  roleType: RoleType | null;
  capabilities: Capability[];
  ip?: string;
  userAgent?: string;
  /** The business on the user's own membership (businessId is the ACTIVE one). */
  ownBusinessId?: string | null;
  /**
   * Set when this request acts in `businessId` through a technician
   * assignment. `endpointIds` null = every computer in that business.
   */
  technician?: TechnicianContext | null;
  /** Every business this user can currently reach as a technician. */
  assignedBusinessIds?: string[];
  platformPermissions?: PlatformPermission[];
  /**
   * 0.161 (§152): set when the caller is an API key. `userId` is then
   * `apikey:<keyId>`, not a person; `roleType` is null; `capabilities` are
   * only what the key's scopes give (machine-principal.ts); it is never a
   * Platform Admin, a technician or an owner, and every interactive check
   * refuses it. The creator is `machine.createdById`, kept apart.
   */
  machine?: MachinePrincipal | null;
}

/** 0.183 (§173): the kinds of authority an account can hold outside one business. */
export type OutsideAuthority = 'platform_admin' | 'platform_permissions' | 'technician_assignment' | 'technician_group' | 'other_membership';

/**
 * Does ONE active technician grant give `capability` on `endpointId`?
 *
 * Capability and computer scope must come from the same grant. The merged
 * `technician.capabilities` / `technician.endpointIds` are a union taken
 * separately, so a grant of `computers:view` on every computer plus a grant of
 * `computers:connect` on one server used to read as "connect anywhere".
 * Every per-computer decision for a technician goes through this instead.
 */
export function technicianGrantAllows(
  technician: TechnicianContext,
  capability: Capability | null,
  endpointId: string,
): boolean {
  return technician.sources.some((s) =>
    (capability === null || (s.capabilities as string[]).includes(capability))
    && (s.endpointIds === null || s.endpointIds.includes(endpointId)));
}

/**
 * 0.186 (§176, R01): does ONE active technician grant give EVERY capability
 * in `capabilities` on `endpointId`? The sources are the live, active,
 * in-date and in-schedule grants resolved for this request
 * (TechnicianAccessService.resolve), so a revoked, expired, unapproved or
 * out-of-hours grant is not among them. Two grants are never combined: a
 * grant of security:view on every computer plus a grant of computers:edit on
 * one server is NOT "security:view and computers:edit on the server's
 * neighbour".
 */
export function technicianGrantAllowsAll(
  technician: TechnicianContext,
  capabilities: readonly Capability[],
  endpointId: string,
): boolean {
  return technician.sources.some((s) =>
    capabilities.every((c) => (s.capabilities as string[]).includes(c))
    && (s.endpointIds === null || s.endpointIds.includes(endpointId)));
}

export function buildActorContext(user: JwtPayload, ip?: string, userAgent?: string): ActorContext {
  if (isMachine(user)) {
    const m = user.machine!;
    return {
      userId: user.sub,
      email: 'api-key',
      tenantId: m.tenantId,
      businessId: m.businessId,
      isPlatformAdmin: false,
      roleType: null,
      capabilities: capabilitiesForScopes(m.scopes) as Capability[],
      ip,
      userAgent,
      ownBusinessId: m.businessId,
      technician: null,
      assignedBusinessIds: [],
      platformPermissions: [],
      machine: m,
    };
  }
  const isPlatformAdmin = user.isPlatformAdmin === true;
  return {
    userId: user.sub,
    email: user.email,
    tenantId: user.tenantId ?? null,
    businessId: user.businessId ?? user.customerId ?? null,
    isPlatformAdmin,
    roleType: user.roleType ?? null,
    capabilities: effectiveCapabilities({
      isPlatformAdmin,
      roleType: user.roleType ?? null,
      capabilities: user.capabilities ?? null,
    }),
    ip,
    userAgent,
    ownBusinessId: user.ownBusinessId ?? null,
    technician: user.technician ?? null,
    assignedBusinessIds: user.assignedBusinessIds ?? [],
    platformPermissions: (user.platformPermissions ?? []) as PlatformPermission[],
  };
}

/**
 * Business isolation, enforced server side.
 *
 * Every business-scoped read and write goes through `resolveScope()` or
 * `businessWhere()`. The rule is deliberately boring:
 *
 *   • Platform Admin may address any business, or none (= platform-wide view).
 *   • Everyone else is pinned to the business on their membership. A request
 *     that names a different business is a 403, not a filtered-empty 200 —
 *     silently returning nothing hides probing from the audit trail.
 *   • A non-admin with no business on their membership can reach nothing.
 *     Fail closed.
 *
 * Nothing here trusts a request body, a path parameter, or the frontend.
 */
@Injectable()
export class AccessControlService {
  constructor(private readonly prisma: PrismaService) {}

  // ── Scope resolution ──────────────────────────────────────────────────────

  /**
   * Decide which business this request operates on.
   *
   * Returns `null` only for a Platform Admin who did not name one, meaning
   * "all businesses". Throws for any attempt to reach across the boundary.
   */
  resolveScope(actor: ActorContext, requestedBusinessId?: string | null): string | null {
    const requested = requestedBusinessId?.trim() || null;

    if (actor.isPlatformAdmin) {
      // Platform Admin bypasses business restrictions, explicitly and audibly.
      return requested;
    }

    if (!actor.businessId) {
      throw new ForbiddenException(
        'Your account is not linked to a customer. Ask your Rem0te administrator to assign one.',
      );
    }

    if (requested && requested !== actor.businessId) {
      throw new ForbiddenException('You do not have access to that customer');
    }

    return actor.businessId;
  }

  /**
   * Same rule as `resolveScope`, but always yields a concrete business id.
   * Use for writes that must land inside one business.
   */
  requireScope(actor: ActorContext, requestedBusinessId?: string | null): string {
    const scope = this.resolveScope(actor, requestedBusinessId);
    if (!scope) {
      throw new ForbiddenException('A customer must be selected for this action');
    }
    return scope;
  }

  /**
   * Prisma `where` fragment constraining a query to the caller's business.
   * `{}` for a platform-wide Platform Admin query.
   */
  businessWhere(actor: ActorContext, requestedBusinessId?: string | null): { customerId?: string } {
    const scope = this.resolveScope(actor, requestedBusinessId);
    return scope ? { customerId: scope } : {};
  }

  /**
   * Prisma `where` fragment for the computers this actor may actually see.
   *
   * Business scope alone is NOT enough. A Business User sees only the
   * computers explicitly granted to them plus any marked COMPANY_WIDE within
   * their own business, so filtering on `customerId` would expose every
   * ASSIGNED_USERS machine in that business to someone with no access to it.
   * Owners and Platform Admins are unrestricted within their scope.
   *
   * Anything that lists, counts, maps, or otherwise derives facts about
   * endpoints must use this rather than `businessWhere` — a map pin is as much
   * a disclosure as a row in a table.
   */
  endpointVisibilityWhere(
    actor: ActorContext,
    requestedBusinessId?: string | null,
  ): Prisma.EndpointWhereInput {
    const scope = this.resolveScope(actor, requestedBusinessId);
    if (this.isBusinessOwner(actor)) {
      return scope ? { customerId: scope } : {};
    }
    // 0.161 (§152): a key sees its own business's computers (resolveScope
    // pinned it), as it always has; what it may do with them is its scopes'.
    if (actor.machine) return { customerId: scope ?? '__none__' };
    if (actor.technician) {
      return { customerId: actor.technician.businessId, ...this.endpointRestrictionWhere(actor) };
    }
    const now = new Date();
    return {
      ...(scope ? { customerId: scope } : {}),
      OR: [
        {
          computerAccess: {
            some: {
              userId: actor.userId,
              // Date bounds are checked here; a weekly schedule cannot be
              // expressed in SQL and is enforced by canReachEndpoint instead —
              // seeing a computer outside its hours is not connecting to it.
              AND: [
                { OR: [{ startsAt: null }, { startsAt: { lte: now } }] },
                { OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] },
              ],
            },
          },
        },
        ...(actor.businessId
          ? [{ accessMode: 'COMPANY_WIDE' as const, customerId: actor.businessId }]
          : []),
      ],
    };
  }

  /**
   * Extra `where` for any endpoint query: a technician whose assignment names
   * specific computers sees only those. `{}` for everyone else (their own
   * rules — business scope, grants — still apply on top).
   */
  endpointRestrictionWhere(actor: ActorContext, capability: Capability = 'computers:view'): Prisma.EndpointWhereInput {
    const t = actor.technician;
    if (!t) return {};
    // Only grants that carry the capability contribute computers — a
    // connect-only grant on one server does not make it show in the list.
    const granting = t.sources.filter((s) => (s.capabilities as string[]).includes(capability));
    if (granting.length === 0) return { id: { in: [] } };
    if (granting.some((s) => s.endpointIds === null)) return {};
    return { id: { in: [...new Set(granting.flatMap((s) => s.endpointIds ?? []))] } };
  }

  /**
   * The per-computer half of every connect / credential decision.
   *
   * One implementation for: Business Owners and Platform Admins (anything in
   * scope), technicians (their assignment's computers), and Business Users
   * (an ACTIVE ComputerAccess grant — inside its dates and schedule — or a
   * COMPANY_WIDE computer in their own business). Callers must already have
   * confirmed business scope.
   */
  async canReachEndpoint(
    actor: ActorContext,
    endpoint: { id: string; customerId: string | null; accessMode: string },
    at: Date = new Date(),
    /** For technicians: the capability that must come from the SAME grant as the computer. */
    capability: Capability | null = null,
  ): Promise<boolean> {
    // A key never connects, reveals a credential or releases a session (§152).
    if (actor.machine) return false;
    if (this.isBusinessOwner(actor)) return true;
    if (actor.technician) {
      if (endpoint.customerId !== actor.technician.businessId) return false;
      return technicianGrantAllows(actor.technician, capability, endpoint.id);
    }
    if (endpoint.accessMode === 'COMPANY_WIDE' && endpoint.customerId === actor.businessId) return true;
    const access = await this.prisma.computerAccess.findFirst({
      where: { endpointId: endpoint.id, userId: actor.userId },
      select: { startsAt: true, expiresAt: true, schedule: true },
    });
    return computerAccessActive(access, at);
  }

  // ── Platform permissions ──────────────────────────────────────────────────

  hasPlatformPermission(actor: ActorContext, perm: PlatformPermission): boolean {
    if (actor.machine) return false;
    return actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(perm);
  }

  assertPlatformPermission(actor: ActorContext, perm: PlatformPermission): void {
    if (actor.machine) refuseMachine('a platform permission');
    if (!this.hasPlatformPermission(actor, perm)) {
      throw new ForbiddenException(
        perm === PLATFORM_PERM.TECHNICIANS_MANAGE
          ? 'Managing technician access needs the "Manage technician access" platform permission'
          : 'Platform permission required',
      );
    }
  }

  // ── Capabilities ──────────────────────────────────────────────────────────

  can(actor: ActorContext, capability: Capability): boolean {
    if (actor.isPlatformAdmin) return true;
    return actor.capabilities.includes(capability);
  }

  assertCapability(actor: ActorContext, ...capabilities: Capability[]): void {
    if (actor.isPlatformAdmin) return;
    const missing = capabilities.filter((c) => !actor.capabilities.includes(c));
    if (missing.length > 0) {
      throw new ForbiddenException(`You do not have permission to do that (${missing.join(', ')})`);
    }
  }

  isBusinessOwner(actor: ActorContext): boolean {
    if (actor.machine) return false;
    return actor.isPlatformAdmin || isOwnerRole(actor.roleType);
  }

  assertBusinessOwner(actor: ActorContext): void {
    if (actor.machine) refuseMachine('an owner-only check');
    if (!this.isBusinessOwner(actor)) {
      throw new ForbiddenException('Business Owner access required');
    }
  }

  assertPlatformAdmin(actor: ActorContext): void {
    if (actor.machine) refuseMachine('a Platform Admin check');
    if (!actor.isPlatformAdmin) {
      throw new ForbiddenException('Platform Admin access required');
    }
  }

  // ── Object-level checks ───────────────────────────────────────────────────

  /**
   * Confirm the caller may see this computer before anything is read from or
   * written to it: the per-id form of `endpointVisibilityWhere`.
   *
   *   • Platform Admin: any computer.
   *   • Business Owner: any computer in their business.
   *   • Technician: the computers their assignment names (per capability).
   *   • Business User: a computer in their business that is COMPANY_WIDE or
   *     granted to them (ComputerAccess, inside its dates). Business scope
   *     alone is not enough — until 0.31.2 it was, and every `:id` route let
   *     a Business User read and change computers granted only to others.
   *
   * Seeing is not connecting: a grant's weekly schedule is not checked here,
   * exactly as the list does not check it. `canReachEndpoint` enforces the
   * schedule wherever a session, credential or command is released.
   *
   * Deliberately raises NotFound rather than Forbidden, for every refusal: a
   * caller poking at ids they may not see learns nothing about whether they
   * exist.
   */
  async assertEndpointInScope(actor: ActorContext, endpointId: string, capability: Capability | null = null) {
    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { id: true, customerId: true, tenantId: true, status: true, accessMode: true, name: true },
    });
    if (!endpoint) throw new NotFoundException('Computer not found');

    if (!actor.isPlatformAdmin) {
      if (!actor.businessId || endpoint.customerId !== actor.businessId) {
        throw new NotFoundException('Computer not found');
      }
      // A technician assigned to named computers cannot address any other,
      // even inside the same business — same NotFound as a foreign id.
      if (actor.technician) {
        if (!technicianGrantAllows(actor.technician, capability, endpoint.id)) {
          throw new NotFoundException('Computer not found');
        }
      } else if (!actor.machine && !this.isBusinessOwner(actor) && endpoint.accessMode !== 'COMPANY_WIDE') {
        // The Business User rule, taken from endpointVisibilityWhere itself so
        // the list and the per-id check cannot drift apart.
        const visible = await this.prisma.endpoint.count({
          where: { AND: [{ id: endpoint.id }, this.endpointVisibilityWhere(actor)] },
        });
        if (visible === 0) throw new NotFoundException('Computer not found');
      }
    }
    return endpoint;
  }

  /**
   * 0.186 (§176, R01): may this caller do something that needs EVERY one of
   * `capabilities` on this computer? Synchronous, for a computer the caller
   * has already been shown (assertEndpointInScope / assertEndpointCapabilities).
   *
   *   • Platform Admin: yes.
   *   • Technician: one active grant that reaches the computer and carries
   *     every capability (technicianGrantAllowsAll). Never a union.
   *   • Everyone else (owner, Business User, API key): the capabilities of
   *     their one membership or key, which apply to every computer they can
   *     see; their visibility is the per-computer half.
   */
  canOnEndpoint(actor: ActorContext, endpointId: string, capabilities: readonly Capability[]): boolean {
    if (actor.isPlatformAdmin) return true;
    if (actor.technician) return technicianGrantAllowsAll(actor.technician, capabilities, endpointId);
    return capabilities.every((c) => actor.capabilities.includes(c));
  }

  /**
   * 0.186 (§176, R01): the one object-level check for an action that needs
   * several capabilities on one computer.
   *
   *   1. visibility: exactly assertEndpointInScope with no capability. A
   *      computer the caller cannot see (another business's, one no grant of
   *      a technician reaches, one not granted to a Business User) is a 404,
   *      the same 404 as an id that does not exist;
   *   2. every capability, by canOnEndpoint: for a technician from one grant
   *      that reaches this computer. Missing any is 403 NO_CAPABILITY, which
   *      is said only about a computer the caller can already see.
   *
   * Never satisfied by `can()` over the merged capabilities.
   */
  async assertEndpointCapabilities(actor: ActorContext, endpointId: string, capabilities: readonly Capability[]) {
    const endpoint = await this.assertEndpointInScope(actor, endpointId, null);
    if (!this.canOnEndpoint(actor, endpoint.id, capabilities)) {
      throw new ForbiddenException({
        code: 'NO_CAPABILITY',
        message: `You do not have permission to do that on this computer (${capabilities.join(', ')}). For a technician, one assignment that covers this computer must carry all of them.`,
      });
    }
    return endpoint;
  }

  /** Confirm a business exists and the caller may address it. */
  async assertBusinessInScope(actor: ActorContext, businessId: string) {
    const scope = this.resolveScope(actor, businessId);
    const business = await this.prisma.customer.findFirst({
      where: { id: businessId, ...(scope ? { id: scope } : {}) },
      select: { id: true, name: true, tenantId: true, isActive: true, isArchived: true, quickConnectEnabled: true },
    });
    if (!business) throw new NotFoundException('Business not found');
    return business;
  }

  /**
   * Confirm a user is a member of the caller's business before the caller may
   * act on them. Platform Admins may act on anyone.
   */
  async assertUserInScope(actor: ActorContext, targetUserId: string) {
    const membership = await this.prisma.membership.findFirst({
      where: {
        userId: targetUserId,
        ...(actor.isPlatformAdmin ? {} : { customerId: actor.businessId ?? '__none__' }),
      },
      include: {
        user: { select: { id: true, email: true, firstName: true, lastName: true, status: true, isPlatformAdmin: true } },
        role: { select: { id: true, name: true, type: true } },
      },
    });
    if (!membership) throw new NotFoundException('User not found in this customer');
    return membership;
  }

  /**
   * The role half of "may I act on this person": a Business Owner must never
   * be able to act on a Platform Admin, and no one may escalate someone
   * (including themselves) to a level at or above their own.
   *
   * 0.183 (§173): on its own this is only for a change that reduces access
   * inside the caller's own business (offboarding from it). Everything else
   * goes through `assertMayManage`, which adds the outside-authority rule.
   */
  assertMayManageLevel(actor: ActorContext, target: { roleType: RoleType | null; isPlatformAdmin: boolean; userId: string }): void {
    if (actor.machine) refuseMachine('managing a person');
    if (actor.isPlatformAdmin) return;

    if (target.isPlatformAdmin) {
      throw new ForbiddenException('Only a Platform Admin can manage a Platform Admin');
    }
    if (!this.isBusinessOwner(actor)) {
      throw new ForbiddenException('Business Owner access required');
    }
    if (isOwnerRole(target.roleType) && target.userId !== actor.userId) {
      throw new ForbiddenException('A Business Owner cannot manage another Business Owner');
    }
  }

  /**
   * 0.183 (§173): what an account holds beyond one business. An account is a
   * person, not a membership: a technician assignment, a technician group,
   * platform permissions and Platform Admin are all keyed by the user, so
   * whoever controls the account's credentials holds every one of them.
   * Assignments count in any state (revoked, pending, expired), because a
   * revoked one can be restored to whoever then holds the account.
   */
  async outsideAuthority(userId: string, businessId: string | null): Promise<OutsideAuthority[]> {
    const [user, assignments, groups, memberships] = await Promise.all([
      this.prisma.user.findUnique({ where: { id: userId }, select: { isPlatformAdmin: true, platformPermissions: true } }),
      this.prisma.technicianAssignment.count({ where: { userId } }),
      this.prisma.technicianGroupMember.count({ where: { userId } }),
      this.prisma.membership.count({ where: { userId, NOT: { customerId: businessId ?? '__none__' } } }),
    ]);
    const held: OutsideAuthority[] = [];
    if (user?.isPlatformAdmin) held.push('platform_admin');
    if ((user?.platformPermissions ?? []).length > 0) held.push('platform_permissions');
    if (assignments > 0) held.push('technician_assignment');
    if (groups > 0) held.push('technician_group');
    if (memberships > 0) held.push('other_membership');
    return held;
  }

  /**
   * May this caller act on this person (their profile, credentials, status,
   * level or capabilities)?
   *
   *   - the role rules of `assertMayManageLevel`;
   *   - 0.183 (§173): a caller who is not a Platform Admin may never act on
   *     an account that holds authority outside the caller's business
   *     (`outsideAuthority`). A Business Owner who could reset such an
   *     account's password, two-factor or access, or change its email, would
   *     sign in as it and inherit its reach into other customers. Always on:
   *     no setting relaxes it. A Platform Admin manages those accounts.
   */
  async assertMayManage(actor: ActorContext, target: { roleType: RoleType | null; isPlatformAdmin: boolean; userId: string }): Promise<void> {
    this.assertMayManageLevel(actor, target);
    if (actor.isPlatformAdmin || target.userId === actor.userId) return;
    const held = await this.outsideAuthority(target.userId, actor.businessId);
    if (held.length > 0) {
      throw new ForbiddenException({
        code: 'PERSON_HAS_OUTSIDE_AUTHORITY',
        message: 'This person\'s account also holds access outside this customer (technician work, platform permissions or another customer). Only a Platform Admin can change it. You can still remove their access to this customer from Offboarding.',
      });
    }
  }
}
