import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import { AccessRevocationEvents } from '../offboarding/access-revocation-events';
import { randomBytes } from 'crypto';
import * as argon2 from 'argon2';
import { Prisma, RoleType } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { likeEscape } from '../common/like';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { revocationInstant } from '../auth/session-revocation';
import { CAP } from '../rbac/capabilities';
import {
  DEFAULT_BUSINESS_USER_CAPABILITIES,
  effectiveCapabilities,
  sanitizeCapabilities,
} from '../rbac/capabilities';
import { emitLosses, peopleOfCustomer, reachCapabilitiesLost } from '../offboarding/access-loss';
import { refuseMachine } from '../common/machine-context';
import { EmailService } from '../email/email.service';
import { apiKeyInviteMail } from '../email/mail-content';
import { PublicUrlService } from '../platform/public-url.service';
import { apiKeyInviteCapabilities } from './apikey-invite';
import { inviteTokenHash } from '../auth/invite-accept';

export interface CreateBusinessDto {
  name: string;
  code?: string;
  email?: string;
  phone?: string;
  address?: string;
  city?: string;
  state?: string;
  country?: string;
  postalCode?: string;
  notes?: string;
}

export interface UpdateBusinessDto extends Partial<CreateBusinessDto> {
  isActive?: boolean;
  quickConnectEnabled?: boolean;
}

/**
 * A Business is a customer organisation. The platform operator creates them;
 * everything inside one — users, computers, sessions, audit — belongs to it
 * and to nothing else.
 *
 * Every method takes an {@link ActorContext} and runs its scope through
 * {@link AccessControlService}. There is no code path here that trusts an id
 * arriving from the client.
 */
@Injectable()
export class BusinessesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly email: EmailService,
    private readonly urls: PublicUrlService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
  ) {}

  /** The platform container every business hangs off. */
  private async platformTenantId(actor: ActorContext): Promise<string> {
    if (actor.tenantId) return actor.tenantId;
    const t = await this.prisma.tenant.findFirst({
      where: { isActive: true },
      orderBy: { createdAt: 'asc' },
      select: { id: true },
    });
    if (!t) throw new BadRequestException('Platform is not initialised');
    return t.id;
  }

  // ── Read ──────────────────────────────────────────────────────────────────

  /**
   * The businesses this caller may list, optionally narrowed by a search.
   * Shared by GET /businesses and global search (SearchService), so the two
   * can never disagree about which businesses a person can find. `search` is
   * a LIKE pattern fragment: callers pass it through likeEscape first.
   */
  listWhere(actor: ActorContext, search?: string): Prisma.CustomerWhereInput {
    const scope = this.acl.resolveScope(actor);
    return {
      ...(scope ? { id: scope } : {}),
      isArchived: false,
      ...(search
        ? {
            OR: [
              { name: { contains: search, mode: 'insensitive' } },
              { code: { contains: search, mode: 'insensitive' } },
              { email: { contains: search, mode: 'insensitive' } },
              { city: { contains: search, mode: 'insensitive' } },
            ],
          }
        : {}),
    };
  }

  async findAll(actor: ActorContext, search?: string) {
    return this.prisma.customer.findMany({
      where: this.listWhere(actor, search ? likeEscape(search) : undefined),
      select: {
        id: true, name: true, code: true, email: true, phone: true,
        address: true, city: true, state: true, country: true, postalCode: true,
        notes: true, isActive: true, quickConnectEnabled: true, createdAt: true,
        _count: { select: { endpoints: true, sites: true, portalUsers: true } },
      },
      orderBy: { name: 'asc' },
    });
  }

  async findOne(actor: ActorContext, id: string) {
    await this.acl.assertBusinessInScope(actor, id);

    // Being in a business is enough to see its name and profile, not its
    // inventory: a member granted no capabilities got every computer and
    // RustDesk ID from here. The computer list goes with `computers:view`,
    // as it does on /endpoints.
    const canSeeComputers = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    const business = await this.prisma.customer.findFirst({
      where: { id, isArchived: false },
      include: {
        sites: { where: { isActive: true } },
        ...(canSeeComputers ? {
          // 0.183 (§173, M2): only the computers this caller sees on
          // /endpoints (endpointVisibilityWhere: a Business User's grants, a
          // technician's assignment), and only the fields listed here. Before
          // 0.183 it was every computer of the business, every column.
          endpoints: {
            where: { AND: [this.acl.endpointVisibilityWhere(actor, id), { status: { not: 'ARCHIVED' as const } }] },
            select: {
              id: true, name: true, hostname: true, status: true, platform: true, osVersion: true,
              agentVersion: true, isOnline: true, lastSeenAt: true, siteId: true, accessMode: true, createdAt: true,
              rustdeskNode: { select: { rustdeskId: true, lastSeenAt: true } },
            },
            orderBy: [{ isOnline: 'desc' as const }, { name: 'asc' as const }],
          },
        } : {}),
        _count: { select: { endpoints: true, sites: true, portalUsers: true } },
      },
    });
    if (!business) throw new NotFoundException('Business not found');
    return business;
  }

  // ── Write ─────────────────────────────────────────────────────────────────

  /** Creating a business is a platform-operator action. */
  async create(actor: ActorContext, dto: CreateBusinessDto) {
    this.acl.assertPlatformAdmin(actor);
    const tenantId = await this.platformTenantId(actor);

    const business = await this.prisma.customer.create({
      data: {
        tenantId,
        name: dto.name,
        code: dto.code ?? null,
        email: dto.email ?? null,
        phone: dto.phone ?? null,
        address: dto.address ?? null,
        city: dto.city ?? null,
        state: dto.state ?? null,
        country: dto.country ?? null,
        postalCode: dto.postalCode ?? null,
        notes: dto.notes ?? null,
        isActive: true,
        isArchived: false,
      },
    });

    await this.audit.log({
      tenantId, customerId: business.id, actorId: actor.userId, actorIp: actor.ip,
      action: 'BUSINESS_CREATED', resource: 'business', resourceId: business.id,
      meta: { name: business.name },
    });

    return business;
  }

  /**
   * 0.273 (§276, K3): a business created by an Agit8or Connect customer
   * import, inside the import's own transaction, so the business, its link
   * and both audit rows commit together or not at all. The caller (the
   * Connect directory service) has already authorized a Platform Admin of
   * this operator tenant on a connection of that tenant. The name is the only
   * field: an import never deploys an agent, assigns a computer, adds a
   * person or grants anything (CUSTOMER_DIRECTORY.md step 4). The audit row
   * carries the source, never the name.
   */
  async createImported(tx: Prisma.TransactionClient, o: { tenantId: string; name: string; actorId: string; connectionId: string }) {
    const business = await tx.customer.create({ data: { tenantId: o.tenantId, name: o.name, isActive: true, isArchived: false } });
    await tx.activityLog.create({ data: this.audit.entry({
      tenantId: o.tenantId, customerId: business.id, actorId: o.actorId, action: 'BUSINESS_CREATED', resource: 'business', resourceId: business.id,
      meta: { source: 'agit8or_connect', connectionId: o.connectionId },
    }) });
    return business;
  }

  /**
   * A Business Owner may edit their own business profile; only a Platform
   * Admin may enable/disable one or flip its Quick Connect switch.
   */
  async update(actor: ActorContext, id: string, dto: UpdateBusinessDto) {
    const existing = await this.acl.assertBusinessInScope(actor, id);

    if (dto.isActive !== undefined && !actor.isPlatformAdmin) {
      throw new BadRequestException('Only a Platform Admin can enable or disable a customer');
    }
    if (dto.quickConnectEnabled !== undefined && !actor.isPlatformAdmin) {
      throw new BadRequestException('Only a Platform Admin can change the Quick Connect setting for a customer');
    }
    if (!actor.isPlatformAdmin) this.acl.assertBusinessOwner(actor);

    const updated = await this.prisma.customer.update({
      where: { id },
      data: {
        ...(dto.name !== undefined ? { name: dto.name } : {}),
        ...(dto.code !== undefined ? { code: dto.code } : {}),
        ...(dto.email !== undefined ? { email: dto.email } : {}),
        ...(dto.phone !== undefined ? { phone: dto.phone } : {}),
        ...(dto.address !== undefined ? { address: dto.address } : {}),
        ...(dto.city !== undefined ? { city: dto.city } : {}),
        ...(dto.state !== undefined ? { state: dto.state } : {}),
        ...(dto.country !== undefined ? { country: dto.country } : {}),
        ...(dto.postalCode !== undefined ? { postalCode: dto.postalCode } : {}),
        ...(dto.notes !== undefined ? { notes: dto.notes } : {}),
        ...(dto.isActive !== undefined ? { isActive: dto.isActive } : {}),
        ...(dto.quickConnectEnabled !== undefined ? { quickConnectEnabled: dto.quickConnectEnabled } : {}),
      },
    });

    if (dto.isActive === false) {
      await this.audit.log({
        tenantId: existing.tenantId, customerId: id, actorId: actor.userId, actorIp: actor.ip,
        action: 'BUSINESS_DISABLED', resource: 'business', resourceId: id,
      });
      // 0.230 (§201): nobody but a Platform Admin connects into a disabled
      // customer (EndpointsService.authorizeConnect), and its members and
      // technicians lose it (ActorResolverService, TechnicianAccessService).
      // Disabling one already disabled or archived narrows nothing.
      if (existing.isActive && !existing.isArchived) {
        await emitLosses(this.revocations, await peopleOfCustomer(this.prisma, id), 'business_disabled', actor);
      }
    }
    if (dto.quickConnectEnabled !== undefined) {
      await this.audit.log({
        tenantId: existing.tenantId, customerId: id, actorId: actor.userId, actorIp: actor.ip,
        action: 'QUICK_CONNECT_SETTING_CHANGED', resource: 'business', resourceId: id,
        meta: { scope: 'business', enabled: dto.quickConnectEnabled },
      });
    }
    await this.audit.log({
      tenantId: existing.tenantId, customerId: id, actorId: actor.userId, actorIp: actor.ip,
      action: 'BUSINESS_UPDATED', resource: 'business', resourceId: id,
      meta: { fields: Object.keys(dto) },
    });

    return updated;
  }

  /** Soft-disable. Keeps the audit trail and the computers intact. */
  async archive(actor: ActorContext, id: string) {
    this.acl.assertPlatformAdmin(actor);
    const existing = await this.acl.assertBusinessInScope(actor, id);

    const updated = await this.prisma.customer.update({
      where: { id },
      data: { isArchived: true, isActive: false },
    });

    await this.audit.log({
      tenantId: existing.tenantId, customerId: id, actorId: actor.userId, actorIp: actor.ip,
      action: 'BUSINESS_DISABLED', resource: 'business', resourceId: id, meta: { archived: true },
    });
    // 0.230 (§201): as disabling, for a customer that was not disabled already.
    if (existing.isActive && !existing.isArchived) {
      await emitLosses(this.revocations, await peopleOfCustomer(this.prisma, id), 'business_archived', actor);
    }
    return updated;
  }

  /**
   * Hard delete — refused unless the business is genuinely empty. "Delete
   * businesses when safe" means exactly that: no computers, no users, no
   * sessions left pointing at it.
   */
  async remove(actor: ActorContext, id: string) {
    this.acl.assertPlatformAdmin(actor);
    const existing = await this.acl.assertBusinessInScope(actor, id);

    const [endpoints, members, sessions, sites] = await Promise.all([
      this.prisma.endpoint.count({ where: { customerId: id } }),
      this.prisma.membership.count({ where: { customerId: id } }),
      this.prisma.supportSession.count({ where: { customerId: id } }),
      this.prisma.site.count({ where: { customerId: id } }),
    ]);

    const blockers: string[] = [];
    if (endpoints) blockers.push(`${endpoints} computer(s)`);
    if (members) blockers.push(`${members} user(s)`);
    if (sessions) blockers.push(`${sessions} session record(s)`);
    if (sites) blockers.push(`${sites} site(s)`);

    if (blockers.length > 0) {
      throw new ConflictException(
        `This customer still has ${blockers.join(', ')}. Move or remove them first, or disable the customer instead.`,
      );
    }

    // Detach audit history rather than deleting it — the record of what
    // happened outlives the business it happened in.
    await this.prisma.activityLog.updateMany({ where: { customerId: id }, data: { customerId: null } });
    await this.prisma.customer.delete({ where: { id } });

    await this.audit.log({
      tenantId: existing.tenantId, actorId: actor.userId, actorIp: actor.ip,
      action: 'BUSINESS_DELETED', resource: 'business', resourceId: id,
      meta: { name: existing.name },
    });
    return { success: true };
  }

  // ── People ────────────────────────────────────────────────────────────────

  /** Everyone who belongs to this business. */
  async listUsers(actor: ActorContext, businessId: string) {
    await this.acl.assertBusinessInScope(actor, businessId);

    return this.prisma.membership.findMany({
      where: { customerId: businessId },
      include: {
        user: {
          select: {
            id: true, email: true, username: true, firstName: true, lastName: true, status: true,
            createdAt: true, phone: true, jobTitle: true, isPlatformAdmin: true,
            mfaMethods: { where: { type: 'TOTP', isActive: true }, select: { id: true } },
          },
        },
        role: { select: { id: true, name: true, type: true } },
      },
      orderBy: { createdAt: 'asc' },
    });
  }

  /**
   * Add a person to a business.
   *
   * A Platform Admin may add anyone to any business. A Business Owner may add
   * Business Users to their own business and nothing else — the level is
   * checked here rather than taken from the request.
   */
  async addUser(
    actor: ActorContext,
    businessId: string,
    dto: {
      email: string;
      firstName?: string;
      lastName?: string;
      level: 'BUSINESS_OWNER' | 'BUSINESS_USER';
      capabilities?: string[];
    },
  ) {
    // 0.161 (§152): a key adds people only through inviteForApiKey.
    if (actor.machine) refuseMachine('an owner-only check');
    const business = await this.acl.assertBusinessInScope(actor, businessId);

    if (dto.level === 'BUSINESS_OWNER' && !actor.isPlatformAdmin) {
      throw new BadRequestException('Only a Platform Admin can create a Business Owner');
    }
    if (!actor.isPlatformAdmin) {
      this.acl.assertBusinessOwner(actor);
    }

    const roleType = dto.level === 'BUSINESS_OWNER' ? RoleType.BUSINESS_OWNER : RoleType.BUSINESS_USER;
    const capabilities =
      roleType === RoleType.BUSINESS_OWNER
        ? []
        : dto.capabilities
          ? sanitizeCapabilities(dto.capabilities)
          : DEFAULT_BUSINESS_USER_CAPABILITIES;
    const { membership, inviteToken, email } = await this.createMember(business, businessId, roleType, capabilities, dto, actor.userId, false, actor.isPlatformAdmin);

    // 0.164: the invitation token is a credential. Its record is written
    // before it is handed back, and a failed record withholds it and removes
    // the invitation (logOrFail); Reset access issues a new one later.
    await this.audit.logOrFail({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_INVITED', resource: 'membership', resourceId: membership.id,
      meta: { email, level: roleType },
    }).catch(async (e) => {
      await this.prisma.invitation.deleteMany({ where: { tokenHash: inviteTokenHash(inviteToken) } }).catch(() => undefined);
      throw e;
    });

    return { membership, inviteToken };
  }

  /**
   * An integration adds a person (0.161, §152; the owner's decision of
   * 2026-12-09). Only for an API key holding `users:write`:
   *
   *   - a Business User only, never a Business Owner;
   *   - with the Business User defaults, or fewer: anything more is refused,
   *     never trimmed;
   *   - only when outbound mail is on, because the invitation goes by email
   *     to the person and nowhere else: no invite token is returned to the key;
   *   - audited as the key (`USER_INVITED`, `via: 'api-key'`, the key id and,
   *     apart, its creator) with logOrFail before the invitation leaves.
   */
  async inviteForApiKey(
    actor: ActorContext,
    dto: { email: string; firstName?: string; lastName?: string; level: 'BUSINESS_OWNER' | 'BUSINESS_USER'; capabilities?: string[] },
  ) {
    const m = actor.machine;
    if (!m || !m.scopes.includes('users:write')) throw new ForbiddenException('Only an API key with users:write invites through this route');
    const businessId = this.acl.requireScope(actor, null);
    const business = await this.acl.assertBusinessInScope(actor, businessId);
    if (dto.level !== 'BUSINESS_USER') {
      throw new BadRequestException({ code: 'API_KEY_OWNER_REFUSED', message: 'Only a Platform Admin can create a Business Owner. An API key adds Business Users only.' });
    }
    const caps = apiKeyInviteCapabilities(dto.capabilities, DEFAULT_BUSINESS_USER_CAPABILITIES);
    if (!caps.ok) {
      throw new BadRequestException({ code: 'API_KEY_CAPABILITIES_REFUSED', message: `An API key may give a new person only the Business User defaults (${DEFAULT_BUSINESS_USER_CAPABILITIES.join(', ')}), or fewer. Refused: ${caps.refused.join(', ')}.` });
    }
    if (!(await this.email.status()).enabled) {
      throw new ConflictException({ code: 'EMAIL_NOT_CONFIGURED', message: 'Outbound email is off, and an invitation made with an API key goes only by email. Turn email on, or add the person in the console.' });
    }

    const { membership, inviteToken, email } = await this.createMember(business, businessId, RoleType.BUSINESS_USER, caps.capabilities, dto, m.createdById, true);

    await this.audit.logOrFail({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_INVITED', resource: 'membership', resourceId: membership.id,
      meta: { email, level: RoleType.BUSINESS_USER, capabilities: caps.capabilities, via: 'api-key', apiKeyId: m.keyId },
    }).catch(async (e) => {
      // 0.164: a failed record removes the invitation it would have sent.
      await this.prisma.invitation.deleteMany({ where: { tokenHash: inviteTokenHash(inviteToken) } }).catch(() => undefined);
      throw e;
    });

    const [sent] = await this.email.send([email], apiKeyInviteMail(business.name, `${this.urls.web()}/accept-invite?token=${inviteToken}`), { customerId: businessId });
    return {
      membership,
      invitation: { delivery: 'email', sent: sent?.ok === true, status: sent?.status ?? 'error' },
    };
  }

  /** The person, their membership and an invitation, for addUser and inviteForApiKey. */
  private async createMember(
    business: { tenantId: string },
    businessId: string,
    roleType: RoleType,
    capabilities: string[],
    dto: { email: string; firstName?: string; lastName?: string },
    invitedById: string,
    newPersonOnly = false,
    /** 0.183 (§173): only a Platform Admin attaches an account that already exists. */
    mayAttachExisting = false,
  ) {
    const email = dto.email.toLowerCase().trim();

    const role = await this.prisma.role.findFirst({
      where: { tenantId: business.tenantId, type: roleType },
      select: { id: true },
    });
    if (!role) throw new BadRequestException(`System role ${roleType} is missing — re-run the seed`);

    let user = await this.prisma.user.findUnique({ where: { email } });
    // 0.161 (§152): a key only ever creates a new person. An existing account
    // (a Platform Admin with no membership included) is never attached by one.
    if (user && newPersonOnly) throw new ConflictException({ code: 'ACCOUNT_EXISTS', message: 'That email already has a rem0te account. Add the person in the console.' });
    if (user && !mayAttachExisting) {
      // 0.183 (§173, C1): an existing account is a person who may already
      // hold access elsewhere: an MSP technician working through assignments,
      // a Platform Admin, someone with platform permissions. Each of those
      // has no membership, so before 0.183 a Business Owner could attach one
      // to their own business and then reset its password, two-factor or
      // access and sign in as it. Only a Platform Admin attaches an account
      // that exists; a Business Owner invites new people.
      const here = await this.prisma.membership.findFirst({ where: { userId: user.id, customerId: businessId }, select: { id: true } });
      if (here) throw new ConflictException('That person is already in this business');
      throw new ConflictException({
        code: 'ACCOUNT_EXISTS',
        message: 'That email already has a rem0te account. Only a Platform Admin can add an existing account to a customer.',
      });
    }
    if (user) {
      const clash = await this.prisma.membership.findFirst({ where: { userId: user.id } });
      if (clash) {
        throw new ConflictException(
          clash.customerId === businessId
            ? 'That person is already in this business'
            : 'That email already belongs to another business',
        );
      }
    } else {
      // Placeholder credential — the invitation token is what actually lets
      // them in. addUser returns it to the person who asked; inviteForApiKey
      // (0.161) emails it to the invitee and never returns it.
      const passwordHash = await argon2.hash(randomBytes(32).toString('hex'), { type: argon2.argon2id });
      // 0.323: the invitee's username is derived from the email by migration
      // 0410's trigger; they or a Platform Admin can change it (§343).
      user = await this.prisma.user.create({
        data: {
          email,
          passwordHash,
          firstName: dto.firstName ?? '',
          lastName: dto.lastName ?? '',
          status: 'INVITED',
        },
      });
    }

    const membership = await this.prisma.membership.create({
      data: {
        userId: user.id,
        tenantId: business.tenantId,
        customerId: businessId,
        roleId: role.id,
        capabilities,
        isActive: true,
      },
      include: {
        user: { select: { id: true, email: true, firstName: true, lastName: true, status: true } },
        role: { select: { id: true, name: true, type: true } },
      },
    });

    const inviteToken = randomBytes(32).toString('hex');
    await this.prisma.invitation.create({
      data: {
        tenantId: business.tenantId,
        invitedById,
        email,
        roleId: role.id,
        tokenHash: inviteTokenHash(inviteToken),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      },
    });

    return { membership, inviteToken, email };
  }

  /** Set exactly which capabilities a Business User holds. */
  async setUserCapabilities(
    actor: ActorContext,
    businessId: string,
    targetUserId: string,
    capabilities: string[],
  ) {
    const business = await this.acl.assertBusinessInScope(actor, businessId);
    if (!actor.isPlatformAdmin) this.acl.assertBusinessOwner(actor);

    const membership = await this.prisma.membership.findFirst({
      where: { userId: targetUserId, customerId: businessId },
      include: {
        role: { select: { type: true } },
        user: { select: { id: true, email: true, isPlatformAdmin: true } },
      },
    });
    if (!membership) throw new NotFoundException('User not found in this customer');

    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId: membership.user.id,
    });

    if (membership.role.type === RoleType.BUSINESS_OWNER) {
      throw new BadRequestException(
        'A Business Owner already holds every customer permission — capabilities apply to Business Users.',
      );
    }

    // Nobody edits their own permissions, not even an owner.
    if (targetUserId === actor.userId) {
      throw new BadRequestException('You cannot change your own permissions');
    }

    const clean = sanitizeCapabilities(capabilities);
    const updated = await this.prisma.membership.update({
      where: { id: membership.id },
      data: { capabilities: clean },
      select: { id: true, capabilities: true },
    });

    await this.audit.log({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_CAPABILITIES_UPDATED', resource: 'membership', resourceId: membership.id,
      meta: { userId: targetUserId, from: membership.capabilities, to: clean },
    });
    // 0.230 (§201): a reach capability gone narrows what they reach here.
    if (reachCapabilitiesLost(
      effectiveCapabilities({ roleType: membership.role.type, capabilities: membership.capabilities }),
      effectiveCapabilities({ roleType: membership.role.type, capabilities: clean }),
    ).length) {
      await this.revocations?.emit({ userId: targetUserId, customerId: businessId, trigger: 'capabilities_narrowed', actorId: actor.userId, actorIp: actor.ip });
    }

    return updated;
  }

  /** Suspend / restore a Business User's access. */
  async setUserActive(actor: ActorContext, businessId: string, targetUserId: string, active: boolean) {
    const business = await this.acl.assertBusinessInScope(actor, businessId);
    if (!actor.isPlatformAdmin) this.acl.assertBusinessOwner(actor);
    if (targetUserId === actor.userId) throw new BadRequestException('You cannot disable your own account');

    const membership = await this.prisma.membership.findFirst({
      where: { userId: targetUserId, customerId: businessId },
      include: {
        role: { select: { type: true } },
        user: { select: { id: true, email: true, isPlatformAdmin: true } },
      },
    });
    if (!membership) throw new NotFoundException('User not found in this customer');

    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId: membership.user.id,
    });

    await this.prisma.membership.update({ where: { id: membership.id }, data: { isActive: active } });
    await this.prisma.user.update({
      where: { id: targetUserId },
      // 0.186 (§176, R08): suspending ends every session and step-up proof.
      data: active ? { status: 'ACTIVE' } : { status: 'SUSPENDED', sessionsValidAfter: revocationInstant() },
    });

    await this.audit.log({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: active ? 'USER_UPDATED' : 'USER_SUSPENDED',
      resource: 'membership', resourceId: membership.id,
      meta: { userId: targetUserId, email: membership.user.email, active },
    });
    // 0.207 (§201): the account is suspended, so every customer.
    if (!active) await this.revocations?.emit({ userId: targetUserId, customerId: null, trigger: 'membership_suspended', actorId: actor.userId, actorIp: actor.ip });
    return { success: true };
  }

  /** Remove someone from a business entirely. */
  async removeUser(actor: ActorContext, businessId: string, targetUserId: string) {
    const business = await this.acl.assertBusinessInScope(actor, businessId);
    if (!actor.isPlatformAdmin) this.acl.assertBusinessOwner(actor);
    if (targetUserId === actor.userId) throw new BadRequestException('You cannot remove your own account');

    const membership = await this.prisma.membership.findFirst({
      where: { userId: targetUserId, customerId: businessId },
      include: {
        role: { select: { type: true } },
        user: { select: { id: true, email: true, isPlatformAdmin: true } },
      },
    });
    if (!membership) throw new NotFoundException('User not found in this customer');

    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId: membership.user.id,
    });

    // Drop every per-computer grant they held in this business, then the
    // membership. Leaving ComputerAccess rows behind would resurrect access
    // if the same person were re-added later.
    await this.prisma.computerAccess.deleteMany({
      where: { userId: targetUserId, endpoint: { customerId: businessId } },
    });
    await this.prisma.membership.delete({ where: { id: membership.id } });

    const remaining = await this.prisma.membership.count({ where: { userId: targetUserId } });
    if (remaining === 0 && !membership.user.isPlatformAdmin) {
      await this.prisma.user.update({ where: { id: targetUserId }, data: { status: 'DELETED' } });
    }

    await this.audit.log({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'USER_DELETED', resource: 'membership', resourceId: membership.id,
      meta: { userId: targetUserId, email: membership.user.email },
    });
    // 0.207 (§201): every customer if the account went with it, else this one.
    await this.revocations?.emit({
      userId: targetUserId, customerId: remaining === 0 && !membership.user.isPlatformAdmin ? null : businessId,
      trigger: 'user_removed', actorId: actor.userId, actorIp: actor.ip,
    });
    return { success: true };
  }

  /** Issue a fresh invitation token, invalidating whatever they had. */
  async resetUserAccess(actor: ActorContext, businessId: string, targetUserId: string) {
    const business = await this.acl.assertBusinessInScope(actor, businessId);
    if (!actor.isPlatformAdmin) this.acl.assertBusinessOwner(actor);

    const membership = await this.prisma.membership.findFirst({
      where: { userId: targetUserId, customerId: businessId },
      include: {
        role: { select: { id: true, type: true } },
        user: { select: { id: true, email: true, isPlatformAdmin: true } },
      },
    });
    if (!membership) throw new NotFoundException('User not found in this customer');

    await this.acl.assertMayManage(actor, {
      roleType: membership.role.type,
      isPlatformAdmin: membership.user.isPlatformAdmin,
      userId: membership.user.id,
    });

    const inviteToken = randomBytes(32).toString('hex');
    await this.prisma.$transaction([
      // Burn any outstanding invitation so only the newest token works.
      this.prisma.invitation.deleteMany({
        where: { email: membership.user.email, acceptedAt: null },
      }),
      this.prisma.invitation.create({
        data: {
          tenantId: business.tenantId,
          invitedById: actor.userId,
          email: membership.user.email,
          roleId: membership.role.id,
          tokenHash: inviteTokenHash(inviteToken),
          expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
        },
      }),
      // Invalidate the current password, every MFA method, and every session
      // signed with them. The JWT strategy does not refuse INVITED, so without
      // sessionsValidAfter whoever was signed in stayed signed in.
      this.prisma.user.update({
        where: { id: targetUserId },
        data: { passwordHash: '', status: 'INVITED', sessionsValidAfter: revocationInstant() },
      }),
      this.prisma.userMfaMethod.updateMany({
        where: { userId: targetUserId },
        data: { isActive: false },
      }),
    ]);

    // 0.230 (§201): the account is back to invited (no password, no MFA,
    // signed out), so it reaches nothing anywhere until it is accepted again.
    // A Platform Admin's too: an invited account is not an active one.
    // Before the audit row below, which can refuse the token but not undo the reset.
    await this.revocations?.emit({ userId: targetUserId, customerId: null, trigger: 'access_reset', actorId: actor.userId, actorIp: actor.ip });

    // 0.164: the new invitation token is withheld, and removed, when its
    // record cannot be written (logOrFail). The reset itself has happened:
    // the person stays signed out until it is repeated.
    await this.audit.logOrFail({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'MFA_RESET', resource: 'user', resourceId: targetUserId,
      meta: { accessReset: true },
    }).catch(async (e) => {
      await this.prisma.invitation.deleteMany({ where: { tokenHash: inviteTokenHash(inviteToken) } }).catch(() => undefined);
      throw e;
    });

    return { inviteToken };
  }
}
