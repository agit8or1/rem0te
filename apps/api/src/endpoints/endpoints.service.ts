import { RemoteHealthService } from '../remote-health/remote-health.service';
import { SessionEventsService } from '../sessions/session-events.service';
import { AccessPolicyService, type LaunchMode } from '../security-controls/access-policy.service';
import { assertAssigned, isUnassigned, UNASSIGNED_MESSAGE } from '../common/unassigned';
import { AbuseGuardService, type AdmitRequest } from '../security-controls/abuse-guard.service';
import {
  Injectable, NotFoundException, ConflictException,
  InternalServerErrorException, BadRequestException, ForbiddenException, Logger, Optional, Inject, ServiceUnavailableException,
} from '@nestjs/common';
import { LINUX_RUSTDESK_REINSTALL } from '../actions/catalog';
import { MdmCorrelationService } from '../mdm-correlation/mdm-correlation.service';
import { AccessRevocationEvents } from '../offboarding/access-revocation-events';
import { emitLosses, peopleOfComputer, usersOfCustomer } from '../offboarding/access-loss';
import { computerAccessActive } from '../rbac/technician-access.service';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { CANDIDATE_LIVE_MS } from '../enrollment/device-secret';
import { rotationRefusal } from '../enrollment/secret-rotation';
import { ConfigService } from '@nestjs/config';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { describeSchedule, parseSchedule } from '../rbac/schedule';
import { Prisma } from '@prisma/client';
import { AGENT_CONTRACT_VERSION, agentMeetsContract } from '../common/agent-contract';
import { isLinuxPlatform, isWindowsPlatform, readOnlyAgentRefusal } from '../common/platform';
import { ActionsService } from '../actions/actions.service';
import type { CreateEndpointDto, UpdateEndpointDto } from './dto/create-endpoint.dto';
import { ALIASES_PER_COMPUTER } from './dto/create-endpoint.dto';
import { EndpointInventoryService } from '../endpoint-inventory/endpoint-inventory.service';
import { likeEscape } from '../common/like';
import { EndpointListService } from './endpoint-list.service';
import { agentRemovalsOf } from './agent-removal';
import { stripEndpointCredentials } from './credential-columns';
import { connectivityOf, HEARTBEAT_STALE_MS } from '../common/connectivity';
import {
  BILLING_EXCLUSION_NOTE_MAX, BILLING_EXCLUSIONS, INVENTORY_STALE_DAYS_DEFAULT, INVENTORY_STALE_DAYS_MAX, INVENTORY_STALE_DAYS_MIN,
  inventoryStateOf, isBillingExclusion, RETIRED_REASONS, retiredReasonOf, validStaleDays, type RetiredReason,
} from '../common/inventory-state';
import { readInventoryStale, readInventoryStaleDays } from './inventory-settings';
import { redactForPeer } from '../integration/timeline';
import { CONTROLS_ALL } from '../common/text';
import { LEGACY_REFUSED_MESSAGE, legacyRefused } from '../msa/managed';
import { RemoteAccessPolicyService } from '../remote-access/remote-access-policy.service';
import { FALLBACK_OFF_MESSAGE } from '../remote-access/fallback';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { NOT_DELIVERED_STANDARD_TEXT, standardAgentMayRunCode, standardAgentRefusal } from '../update-trust/standard-agent';
import { runsSignedAgent } from '../common/agent-identity';
import { recordChanges } from '../endpoint-inventory/change-history';

/**
 * Computers.
 *
 * Business isolation rule for this whole file: nothing is read or written by
 * id until `acl.assertEndpointInScope()` has confirmed the computer belongs
 * to the caller's business, and every list query carries the scope filter.
 * Platform Admins are the only actors who see across businesses, and that is
 * decided inside AccessControlService, never here.
 */
export interface ConnectOptions {
  mode?: LaunchMode;
  via?: 'browser' | 'launcher';
  /** Count this as a launch against the fleet limits, from this entry point. */
  admit?: AdmitRequest['entryPoint'];
  stage?: 'authorize' | 'grant' | 'connect' | 'redeem' | 'launcher_issue' | 'launcher_redeem';
  /**
   * Called once the launch is allowed and before it is counted, with whether
   * it would release this computer's permanent password. The routes use it to
   * demand a fresh step-up for that — the same one Reveal needs — so a
   * refusal there neither counts a launch nor mints anything.
   */
  credentialGate?: () => Promise<void>;
  /**
   * 0.73 (§83): a Managed Secure Access Connect, from MsaSessionService only.
   * Allowed only on a verified managed computer (and every other one is
   * refused msa_not_managed); the launch policy runs exactly as for Legacy,
   * with view-only and consent enforceable (the grant's agent enforces
   * them). No permanent password is released on this path: there is none.
   */
  managed?: true;
}
export type ConnectDecision =
  | { ok: true; mode: LaunchMode; revealCredential: boolean; path: string; maxSessionMinutes: number | null; fallbackRefused?: boolean }
  | { ok: false; reason: string; message?: string; status?: string };

/**
 * 0.283 (§290): a computer's replacement link (Endpoint.replacedById) is read
 * through GET /endpoints/:id/duplicates, as this caller may see it; no
 * full-row read returns it, so neither does the public API's computer view.
 */
function withoutLineage<T extends object>(row: T): T {
  const out = { ...row } as Record<string, unknown>;
  delete out.replacedById;
  return out as T;
}

@Injectable()
export class EndpointsService {
  private readonly logger = new Logger(EndpointsService.name);
  private readonly encKey: Buffer;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly config: ConfigService,
    private readonly acl: AccessControlService,
    private readonly inventory: EndpointInventoryService,
    private readonly actors: ActorResolverService,
    private readonly policy: AccessPolicyService,
    private readonly abuse: AbuseGuardService,
    private readonly deviceList: EndpointListService,
    private readonly remoteAccess: RemoteAccessPolicyService,
    private readonly remoteHealth: RemoteHealthService,
    private readonly sessionEvents: SessionEventsService,
    private readonly updateTrust: UpdateTrustService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
    // 0.282 (§289): archiving, restoring or moving a computer changes its MDM match; never fails the request.
    @Optional() @Inject(MdmCorrelationService) private readonly mdmCorrelation?: MdmCorrelationService,
    // 0.309 (§313): a Linux computer's RustDesk rotation is a signed plan (ActionsService, global).
    @Optional() @Inject(ActionsService) private readonly actions?: ActionsService,
  ) {
    const rawKey = this.config.get<string>('ENCRYPTION_KEY');
    if (!rawKey || !/^[0-9a-fA-F]{64}$/.test(rawKey) || rawKey.toLowerCase() === '0'.repeat(64)) {
      throw new Error('ENCRYPTION_KEY is missing or invalid — refusing to start. Set a 64-hex-char key.');
    }
    this.encKey = Buffer.from(rawKey, 'hex');
  }

  // ── Crypto helpers ────────────────────────────────────────────────────────

  private encryptPassword(text: string): string {
    // 12 bytes is the GCM standard nonce length. The IV is stored with each
    // record, so anything written when this was 16 still decrypts.
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encKey, iv);
    const enc = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
  }

  private decryptPassword(data: string): string {
    const [ivHex, tagHex, encHex] = data.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const tag = Buffer.from(tagHex, 'hex');
    const enc = Buffer.from(encHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encKey, iv, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    return decipher.update(enc).toString('utf8') + decipher.final('utf8');
  }

  /**
   * Never let permanentPassword ciphertext past the service boundary.
   *
   * 0.233.6 (§308, sec.computer-answer-credential-fields): nor a credential
   * column. The reads and writes below return every Endpoint column, and
   * until 0.233.6 that included the standard tray key's lookup id and
   * digest, and the detail answer's support sessions carried their telemetry
   * token digest. No page reads them. stripEndpointCredentials
   * (credential-columns.ts) removes them for every caller.
   */
  private stripSecrets<T extends { rustdeskNode?: { permanentPassword?: string | null } | null } | null>(row: T): T {
    if (!row) return row;
    stripEndpointCredentials(row);
    // Keep the vault boundary explicit as well as applying the shared column filter.
    const r = row as unknown as Record<string, unknown>;
    if ('trayKeyHash' in r) delete r.trayKeyHash;
    if ('trayKeyId' in r) delete r.trayKeyId;
    const node = row.rustdeskNode;
    if (node) {
      const { permanentPassword, ...rest } = node as { permanentPassword?: string | null } & Record<string, unknown>;
      (row as unknown as { rustdeskNode: unknown }).rustdeskNode = { ...rest, hasPassword: !!permanentPassword };
    }
    return row;
  }

  // ── Reads ─────────────────────────────────────────────────────────────────

  /**
   * The computers this person may actually connect to.
   *
   * Business Owners and Platform Admins see everything in scope. A Business
   * User sees the computers explicitly granted to them, plus any marked
   * COMPANY_WIDE inside their own business — and only if they hold
   * `computers:view`.
   */
  async myComputers(actor: ActorContext) {
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) return [];

    const rows = await this.prisma.endpoint.findMany({
      where: {
        status: 'ACTIVE',
        // Shared with the dashboard map so the two can never disagree about
        // who may see which computer.
        ...this.acl.endpointVisibilityWhere(actor),
      },
      orderBy: [{ isOnline: 'desc' }, { name: 'asc' }],
      include: {
        customer: { select: { id: true, name: true } },
        rustdeskNode: { select: { rustdeskId: true, lastSeenAt: true, permanentPassword: true } },
      },
    });
    const now = Date.now();
    return rows.map((r) => ({ ...this.stripSecrets(r), connectivity: connectivityOf(r.isOnline, r.lastSeenAt, now) }));
  }

  async findConnected(actor: ActorContext) {
    // The same rule as every listing: a Business User sees only the computers
    // granted to them or shared company-wide, not every online one in the
    // business. AND-ed, because the visibility rule carries its own OR.
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), { isOnline: true, status: 'ACTIVE' }] },
      orderBy: { lastSeenAt: 'desc' },
      include: {
        customer: { select: { id: true, name: true } },
        site: { select: { id: true, name: true } },
        rustdeskNode: { select: { rustdeskId: true, lastSeenAt: true, permanentPassword: true } },
        tags: true,
      },
    });
    return rows.map((r) => this.stripSecrets(r));
  }

  async findAll(actor: ActorContext, params: {
    search?: string; businessId?: string; status?: string;
    tag?: string; platform?: string; page?: number; limit?: number;
  }) {
    const page = params.page ?? 1;
    const limit = Math.min(params.limit ?? 50, 200);
    const skip = (page - 1) * limit;
    const where = this.listWhere(actor, params);

    const [endpoints, total] = await Promise.all([
      this.prisma.endpoint.findMany({
        where,
        skip,
        take: limit,
        orderBy: { updatedAt: 'desc' },
        include: EndpointsService.LIST_INCLUDE,
      }),
      this.prisma.endpoint.count({ where }),
    ]);

    const now = Date.now();
    return { endpoints: endpoints.map((e) => ({ ...this.stripSecrets(withoutLineage(e)), connectivity: connectivityOf(e.isOnline, e.lastSeenAt, now) })), total, page, limit, pages: Math.ceil(total / limit) };
  }

  private static readonly LIST_INCLUDE = {
    customer: { select: { id: true, name: true } },
    site: { select: { id: true, name: true } },
    rustdeskNode: { select: { rustdeskId: true, lastSeenAt: true, permanentPassword: true } },
    tags: true,
    aliases: { where: { isPrimary: true }, take: 1 },
    enrollment: { select: { status: true } },
  } as const;

  /** The list's where: the caller's visibility AND-ed with the filters (findAll and findAllByCursor). */
  private listWhere(actor: ActorContext, params: { search?: string; businessId?: string; status?: string; tag?: string; platform?: string }): Prisma.EndpointWhereInput {
    // A Platform Admin may narrow to one business with ?businessId=;
    // anyone else asking for a business that is not theirs gets a 403 here.
    const scope = this.acl.resolveScope(actor, params.businessId);

    // The same visibility rule as the device list, the dashboard and My
    // devices (0.31). Scoping by business alone showed a Business User every
    // computer in it, including ASSIGNED_USERS machines granted only to
    // others; connecting was still refused, but names and details leaked.
    // AND-ed, never spread: the rule is an OR, and so is the search below —
    // spread into one object, the search would replace it.
    const visibility = this.acl.endpointVisibilityWhere(actor, params.businessId === 'null' ? undefined : params.businessId);
    // '%', '_' and '\\' in a search are literal (likeEscape).
    const term = params.search ? likeEscape(params.search) : undefined;
    const filters: Record<string, unknown> = {
      // "unassigned" is a platform-admin-only view — a business can never own
      // a computer that belongs to no business.
      ...(!scope && params.businessId === 'null' ? { customerId: null } : {}),
      ...(params.status ? { status: params.status } : {}),
      ...(params.platform ? { platform: params.platform } : {}),
      ...(term ? {
        OR: [
          { name: { contains: term, mode: 'insensitive' } },
          { hostname: { contains: term, mode: 'insensitive' } },
          { ipAddress: { contains: term, mode: 'insensitive' } },
          { osVersion: { contains: term, mode: 'insensitive' } },
          { aliases: { some: { alias: { contains: term, mode: 'insensitive' } } } },
          { rustdeskNode: { rustdeskId: { contains: term, mode: 'insensitive' } } },
        ],
      } : {}),
      ...(params.tag ? { tags: { some: { tag: params.tag } } } : {}),
    };
    return { AND: [visibility, filters as Prisma.EndpointWhereInput] };
  }

  /**
   * 0.285 (§292, dm.inventory-reconciliation-api; P30): the same list, paged
   * by id for a reconciliation sweep. Ordered by id, so a computer never moves
   * between pages while they are read (findAll orders by updatedAt, which every
   * heartbeat moves). `cursor` is the last id of the previous page (null to
   * start); `updatedSince` keeps computers changed at or after it. `asOf` is
   * when the first query ran: the next sync's `updatedSince`.
   */
  async findAllByCursor(actor: ActorContext, params: {
    search?: string; status?: string; platform?: string; cursor: string | null; updatedSince: Date | null; limit: number;
  }) {
    const asOf = new Date();
    const limit = Math.min(Math.max(params.limit, 1), 200);
    const where: Prisma.EndpointWhereInput = {
      AND: [
        this.listWhere(actor, params),
        params.cursor ? { id: { gt: params.cursor } } : {},
        params.updatedSince ? { updatedAt: { gte: params.updatedSince } } : {},
      ],
    };
    const rows = await this.prisma.endpoint.findMany({ where, orderBy: { id: 'asc' }, take: limit + 1, include: EndpointsService.LIST_INCLUDE });
    const more = rows.length > limit;
    const page = rows.slice(0, limit);
    const now = Date.now();
    return {
      endpoints: page.map((e) => ({ ...this.stripSecrets(withoutLineage(e)), connectivity: connectivityOf(e.isOnline, e.lastSeenAt, now) })),
      nextCursor: more ? page[page.length - 1].id : null, limit, asOf: asOf.toISOString(),
    };
  }

  async findOne(actor: ActorContext, id: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);

    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id },
      include: {
        customer: true,
        site: true,
        groupMemberships: { select: { group: { select: { id: true, name: true } } } },
        // The ciphertext is selected only to be collapsed into a boolean below.
        // Plaintext is reachable only through the audited password route.
        rustdeskNode: {
          select: {
            id: true, rustdeskId: true, managementId: true, hostname: true, platform: true,
            version: true, lastSeenAt: true, createdAt: true, permanentPassword: true,
          },
        },
        enrollment: true,
        aliases: true,
        tags: true,
        noteRels: {
          include: { author: { select: { id: true, firstName: true, lastName: true } } },
          orderBy: { createdAt: 'desc' },
          take: 20,
        },
        supportSessions: {
          include: { technician: { select: { id: true, firstName: true, lastName: true } } },
          orderBy: { createdAt: 'desc' },
          take: 10,
        },
      },
    });
    if (!endpoint) throw new NotFoundException('Computer not found');
    // Every group it is in, by name: its static groups (0.34) and, from
    // 0.35, the rule groups of its business it matches — computed now, as
    // this caller sees them, by the device list's own evaluation.
    const { groupMemberships, ...rest } = endpoint;
    const groups = await this.deviceList.groupsOfComputer(actor, { id: endpoint.id, customerId: endpoint.customerId }, groupMemberships.map((m) => m.group));
    // 0.35: reachable is not reporting — see common/connectivity.ts.
    // 0.70.1: `agentVersion` stays the recorded label; `agentVersionView` is
    // what the page shows (a signed agent on the published build shows the
    // published release).
    // 0.244 (§240): the agent removed at the computer since its current
    // enrolment, from the audit row its report wrote (agent-removal.ts).
    const agentRemoval = (await agentRemovalsOf(this.prisma, [endpoint.id])).get(endpoint.id) ?? null;
    // 0.279 (§286, dm.inventory-state): derived in common/inventory-state.ts, never stored.
    const stale = await readInventoryStale(this.prisma);
    return this.stripSecrets({
      ...withoutLineage(rest), groups, connectivity: connectivityOf(endpoint.isOnline, endpoint.lastSeenAt), agentVersionView: this.deviceList.agentVersionOf(endpoint), agentRemoval,
      // 0.310 (macos.management-worker): null unless a Mac's worker has polled.
      macosWorker: this.deviceList.macosWorkerOf(endpoint),
      // 0.313 (dm.linux-worker-update-console): null unless a Linux computer's worker has polled; never its digest.
      linuxWorker: this.deviceList.linuxWorkerOf(endpoint),
      inventoryState: inventoryStateOf(endpoint, stale.ms), inventoryStaleDays: stale.days, retiredReason: retiredReasonOf(endpoint),
    });
  }

  // ── Writes ────────────────────────────────────────────────────────────────

  /**
   * A device group a computer of `businessId` may be put in: that business's
   * own, or a pre-0.33 group with no business in the same tenant. Anything
   * else is refused with the same message as a group that does not exist.
   */
  private async assertGroupFor(groupId: string, businessId: string, tenantId: string) {
    const g = await this.prisma.endpointGroup.findFirst({
      where: { id: groupId, OR: [{ customerId: businessId }, { customerId: null, tenantId }] }, select: { id: true, kind: true },
    });
    if (!g) throw new BadRequestException('Unknown device group for this customer');
    // 0.34: a rule group's members follow its rule; nothing joins one by hand.
    if (g.kind === 'RULE') throw new BadRequestException({ code: 'RULE_GROUP', message: 'That is a rule group: a device is in it when it matches the rule, so it cannot be put in one.' });
  }

  async create(actor: ActorContext, dto: CreateEndpointDto & { businessId?: string }) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_ADD);

    // The business a computer lands in is decided by the scope rule, never by
    // whatever id the client put in the body.
    const businessId = this.acl.requireScope(actor, dto.businessId ?? dto.customerId);
    const business = await this.prisma.customer.findUnique({
      where: { id: businessId },
      select: { id: true, tenantId: true },
    });
    if (!business) throw new NotFoundException('Business not found');

    // A site, if given, has to belong to the same business.
    if (dto.siteId) {
      const site = await this.prisma.site.findFirst({
        where: { id: dto.siteId, customerId: businessId }, select: { id: true },
      });
      if (!site) throw new BadRequestException('That site does not belong to this customer');
    }

    // So does a device group (0.33): a group holds only its own business's
    // computers. Before 0.33 this id was stored unchecked. Since 0.34 it is
    // the computer's first membership, not a column.
    if (dto.endpointGroupId) await this.assertGroupFor(dto.endpointGroupId, businessId, business.tenantId);

    // Typing in a RustDesk ID is a Platform Admin action. A node created this
    // way has no device secret, and the installer's heartbeat fallback used to
    // bind the first secret it saw — so a Business Owner who learned another
    // business's machine ID (they get read out over the phone) could register
    // it first and receive that machine's secret and permanent password when
    // its real installer ran. Everyone else enrolls through a claim token,
    // which is the only path that proves the machine was handed an installer.
    if (dto.rustdeskId) {
      this.acl.assertPlatformAdmin(actor);
      if (!/^[0-9]{6,15}$/.test(dto.rustdeskId)) {
        throw new BadRequestException('A RustDesk ID is 6 to 15 digits');
      }
      const taken = await this.prisma.rustdeskNode.findUnique({
        where: { rustdeskId: dto.rustdeskId }, select: { id: true },
      });
      if (taken) throw new ConflictException('That RustDesk ID cannot be added');
    }

    const endpoint = await this.prisma.endpoint.create({
      data: {
        tenantId: business.tenantId,
        customerId: businessId,
        name: dto.name,
        description: dto.description,
        siteId: dto.siteId,
        ...(dto.endpointGroupId ? { groupMemberships: { create: { endpointGroupId: dto.endpointGroupId, addedById: actor.userId } } } : {}),
        hostname: dto.hostname,
        platform: dto.platform,
        osVersion: dto.osVersion,
        ipAddress: dto.ipAddress,
        macAddress: dto.macAddress,
        serialNumber: dto.serialNumber,
        isManaged: dto.isManaged ?? false,
        enrollment: { create: { status: 'PENDING' } },
        ...(dto.rustdeskId ? {
          rustdeskNode: { create: { tenantId: business.tenantId, rustdeskId: dto.rustdeskId, platform: dto.platform } },
        } : {}),
      },
    });

    await this.audit.log({
      action: 'ENDPOINT_CREATED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: business.tenantId, customerId: businessId,
      resource: 'endpoint', resourceId: endpoint.id, meta: { name: endpoint.name },
    });
    return stripEndpointCredentials(endpoint);
  }

  async update(actor: ActorContext, id: string, dto: UpdateEndpointDto) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);

    // Only a Platform Admin may move a computer between businesses.
    if (dto.customerId !== undefined && dto.customerId !== existing.customerId) {
      this.acl.assertPlatformAdmin(actor);
      // 0.57 (§70): out of the unassigned pool only through adoption — a
      // fresh sign-in, the tenant set with the business, a site, and an
      // ENDPOINT_ADOPTED audit row naming who approved it. This route used to
      // set the business and leave the tenant (and the RustDesk node's) null.
      if (isUnassigned(existing)) {
        throw new BadRequestException({ code: 'USE_ADOPTION', message: 'Assign an unassigned device from Devices → Unassigned.' });
      }
      if (dto.customerId) {
        const target = await this.prisma.customer.findUnique({
          where: { id: dto.customerId }, select: { id: true, tenantId: true },
        });
        if (!target) throw new NotFoundException('Target customer not found');
      }
    }

    // A site must belong to the business the computer ends up in. Unchecked,
    // pointing a computer at another business's site id put that site's
    // contact details into findOne for this business.
    if (dto.siteId) {
      const targetBusiness = dto.customerId !== undefined ? dto.customerId : existing.customerId;
      const site = await this.prisma.site.findFirst({
        where: { id: dto.siteId, customerId: targetBusiness ?? '__none__' }, select: { id: true },
      });
      if (!site) throw new BadRequestException('That site does not belong to this customer');
    }

    // Moving a computer to another business takes it out of every device
    // group of the old one: the endpoint_leaves_foreign_groups trigger
    // (migration 0049) does it in the same statement, for this path and any
    // other that changes customerId. Which ones it left goes in the audit.
    const movesBusiness = dto.customerId !== undefined && dto.customerId !== existing.customerId;
    const leftGroups = movesBusiness
      ? (await this.prisma.endpointGroupMember.findMany({ where: { endpointId: id }, select: { group: { select: { id: true, name: true } } } })).map((m) => m.group)
      : [];

    // 0.68: the nickname is trimmed and never blank; an empty description
    // clears it. Nothing the agent reports writes `name` after enrolment, so a
    // nickname stays until someone changes it (the hostname is its own field).
    const name = dto.name !== undefined ? dto.name.trim() : undefined;
    if (name !== undefined && !name) throw new BadRequestException({ code: 'NAME_REQUIRED', message: 'A device needs a name.' });
    const description = dto.description !== undefined ? (dto.description.trim() || null) : undefined;
    const renamed = name !== undefined && name !== existing.name ? { before: existing.name, after: name } : null;
    const priorDescription = description !== undefined
      ? (await this.prisma.endpoint.findUnique({ where: { id }, select: { description: true } }))?.description ?? null
      : null;
    const describedChanged = description !== undefined && description !== priorDescription;

    const endpoint = await this.prisma.endpoint.update({
      where: { id },
      data: {
        ...(name !== undefined ? { name } : {}),
        ...(description !== undefined ? { description } : {}),
        ...(dto.customerId !== undefined ? { customerId: dto.customerId } : {}),
        ...(dto.siteId !== undefined ? { siteId: dto.siteId } : {}),
        ...(dto.hostname !== undefined ? { hostname: dto.hostname } : {}),
        ...(dto.platform !== undefined ? { platform: dto.platform } : {}),
        ...(dto.osVersion !== undefined ? { osVersion: dto.osVersion } : {}),
        ...(dto.ipAddress !== undefined ? { ipAddress: dto.ipAddress } : {}),
        ...(dto.isManaged !== undefined ? { isManaged: dto.isManaged } : {}),
        ...(dto.aiTimeline !== undefined ? { aiTimeline: dto.aiTimeline } : {}),
      },
    });

    await this.audit.log({
      action: 'ENDPOINT_UPDATED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
      resource: 'endpoint', resourceId: id,
      ...(movesBusiness || renamed || describedChanged ? { meta: {
        ...(movesBusiness ? { movedToBusiness: dto.customerId ?? null, leftGroups } : {}),
        ...(renamed ? { renamed } : {}),
        ...(describedChanged ? { descriptionChanged: true } : {}),
      } } : {}),
    });
    // 0.282 (§289): a computer that moves business ends its MDM match there (business_changed) and is matched in the new one.
    if (movesBusiness) await this.mdmCorrelation?.reconcile(id, existing.customerId);
    // 0.284 (§291, dm.change-history-complete): a rename in the computer's own
    // change history too, beside the audit row above, under the customer it
    // had when it was renamed.
    if (renamed) {
      const failed = await recordChanges(this.prisma, id, existing.customerId ?? null, [{ category: 'identity', change: 'changed', subject: 'Name', before: renamed.before, after: renamed.after }]);
      if (failed) this.logger.warn(`rename history for ${id}: ${String(failed)}`);
    }
    return stripEndpointCredentials(endpoint);
  }

  /**
   * 0.279 (§286, dm.inventory-state): the reason is one of RETIRED_REASONS,
   * chosen in the archive dialog (default `archived`); retiredAt is when it
   * was first archived. Archiving one already archived changes only the
   * reason. Migration 0226's trigger keeps both with the status for every
   * other writer too.
   */
  async archive(actor: ActorContext, id: string, body?: unknown) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_REMOVE);
    this.acl.assertCapability(actor, CAP.COMPUTERS_REMOVE);
    const raw = body && typeof body === 'object' ? (body as { reason?: unknown }).reason : undefined;
    if (raw !== undefined && !(RETIRED_REASONS as readonly unknown[]).includes(raw)) {
      throw new BadRequestException({ code: 'BAD_RETIRED_REASON', message: `reason must be one of: ${RETIRED_REASONS.join(', ')}` });
    }
    const reason: RetiredReason = (raw as RetiredReason | undefined) ?? 'archived';

    const grantees = (await this.prisma.computerAccess.findMany({ where: { endpointId: id }, select: { userId: true } })).map((g) => g.userId);
    const endpoint = await this.prisma.endpoint.update({
      where: { id },
      data: { status: 'ARCHIVED', retiredReason: reason, ...(existing.status !== 'ARCHIVED' ? { retiredAt: new Date() } : {}) },
    });
    // Revoke every standing grant — an archived computer nobody can reach is
    // the point of archiving it.
    await this.prisma.computerAccess.deleteMany({ where: { endpointId: id } });

    await this.audit.log({
      action: 'ENDPOINT_ARCHIVED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
      resource: 'endpoint', resourceId: id, meta: { reason },
    });
    // 0.230 (§201): nobody connects to an archived computer, a Platform Admin
    // included (authorizeConnect), so everyone who could reach it lost it.
    // Archiving one already archived narrows nothing.
    if (existing.status !== 'ARCHIVED' && existing.customerId) {
      await emitLosses(this.revocations, await peopleOfComputer(this.prisma, existing.customerId, id, grantees), 'computer_archived', actor);
    }
    // 0.282 (§289): the computer's MDM match is ended (endpoint_retired), never deleted, and its customer's other computers with the same serial are evaluated again.
    await this.mdmCorrelation?.reconcile(id);
    return stripEndpointCredentials(endpoint);
  }

  /**
   * Undo an archive. Archiving is one click on the device page, and before
   * this there was no way back short of editing the database.
   *
   * Grants deleted by the archive are not restored — nothing recorded them —
   * so an ASSIGNED_USERS computer comes back reachable only by those who can
   * see every computer, and its users have to be assigned again.
   */
  async restore(actor: ActorContext, id: string) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_REMOVE);
    this.acl.assertCapability(actor, CAP.COMPUTERS_REMOVE);
    if (existing.status !== 'ARCHIVED') throw new BadRequestException('This device is not archived');

    // Back to wherever its enrolment had got to: a machine still waiting for
    // a business is PENDING_ENROLLMENT, everything else is ACTIVE.
    const status = existing.customerId ? 'ACTIVE' : 'PENDING_ENROLLMENT';
    // 0.279 (§286): no longer retired, so no retirement facts (0226's trigger clears them too).
    // 0.291 (§297): the restore, its audit row and the reopening of any
    // suggestion confirmed against this computer (it was retired as replaced)
    // are one transaction. Reopening puts the pair back in front of a person as
    // an open suggestion: nothing is merged, moved or un-retired on the other
    // computer, and the earlier confirmation's audit row stays as it was.
    const now = new Date();
    const endpoint = await this.prisma.$transaction(async (tx) => {
      const row = await tx.endpoint.update({ where: { id }, data: { status, retiredAt: null, retiredReason: null } });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'ENDPOINT_RESTORED', actorId: actor.userId, actorIp: actor.ip,
          tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
          resource: 'endpoint', resourceId: id, meta: { status },
        }),
      });
      // Only inside one customer: both computers still in the suggestion's customer.
      const confirmed = existing.customerId ? await tx.deviceDuplicateSuggestion.findMany({
        where: { olderEndpointId: id, state: 'confirmed', customerId: existing.customerId, newer: { customerId: existing.customerId } },
        select: { id: true, customerId: true, basis: true, newerEndpointId: true, decidedAt: true, decidedById: true },
      }) : [];
      for (const c of confirmed) {
        const n = await tx.deviceDuplicateSuggestion.updateMany({
          where: { id: c.id, state: 'confirmed' },
          data: { state: 'open', decidedAt: null, decidedById: null, reopenedAt: now, reopenedById: actor.userId, lastSeenAt: now },
        });
        if (n.count !== 1) continue;
        await tx.activityLog.create({
          data: this.audit.entry({
            action: 'DEVICE_DUPLICATE_REOPENED', actorId: actor.userId, actorIp: actor.ip,
            tenantId: existing.tenantId ?? undefined, customerId: c.customerId,
            resource: 'endpoint', resourceId: id,
            meta: { suggestionId: c.id, basis: c.basis, olderEndpointId: id, newerEndpointId: c.newerEndpointId, reason: 'older_restored', priorDecidedAt: c.decidedAt?.toISOString() ?? null, priorDecidedById: c.decidedById },
          }),
        });
      }
      return row;
    });
    // 0.282 (§289): a restored computer is matched again; its earlier rows stay as history.
    await this.mdmCorrelation?.reconcile(id);
    return stripEndpointCredentials(endpoint);
  }

  /**
   * 0.279 (§286, dm.billing-exclusion): a computer's billing exclusion — a
   * note for whoever counts billable devices (ClientSt0r owns eligibility,
   * pricing and invoices; nothing here computes an amount). computers:edit on
   * this computer, the same scope as editing it. The value is closed
   * (BILLING_EXCLUSIONS); the note is optional, beside an exclusion only, one
   * line of at most 200 characters, and stored redacted (credentials, keys,
   * e-mail and network addresses, RustDesk IDs and profile paths removed by
   * the integration's own redactForPeer). The change and its audit row are
   * one transaction; the row records the values and whether the note changed
   * and was redacted, never the note itself.
   *
   * It writes these three columns and nothing else: no row is deleted, and
   * management, monitoring, patching, access and the inventory state are
   * untouched.
   */
  async setBillingExclusion(actor: ActorContext, id: string, body: unknown) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    const b = (body && typeof body === 'object' ? body : {}) as { exclusion?: unknown; note?: unknown };
    if (!isBillingExclusion(b.exclusion)) {
      throw new BadRequestException({ code: 'BAD_BILLING_EXCLUSION', message: `exclusion must be one of: ${BILLING_EXCLUSIONS.join(', ')}` });
    }
    if (b.note !== undefined && b.note !== null && typeof b.note !== 'string') {
      throw new BadRequestException({ code: 'BAD_BILLING_EXCLUSION', message: 'note must be text' });
    }
    const typed = typeof b.note === 'string' ? b.note.replace(CONTROLS_ALL, ' ').replace(/\s+/g, ' ').trim() : '';
    if (typed.length > BILLING_EXCLUSION_NOTE_MAX) {
      throw new BadRequestException({ code: 'BAD_BILLING_EXCLUSION', message: `note must be at most ${BILLING_EXCLUSION_NOTE_MAX} characters` });
    }
    if (typed && b.exclusion === 'none') {
      throw new BadRequestException({ code: 'BAD_BILLING_EXCLUSION', message: 'a note goes only with an exclusion' });
    }
    const red = typed ? redactForPeer(typed) : null;
    const note = red ? red.text.slice(0, BILLING_EXCLUSION_NOTE_MAX) || null : null;
    const redacted = red ? Object.entries(red.counts).filter(([, n]) => n > 0).map(([k]) => k) : [];
    const cur = await this.prisma.endpoint.findUniqueOrThrow({ where: { id }, select: { billingExclusion: true, billingExclusionNote: true, billingExclusionAt: true } });
    const before = { exclusion: cur.billingExclusion, note: cur.billingExclusionNote };
    if (before.exclusion === b.exclusion && (before.note ?? null) === note) {
      return { endpointId: id, ...cur, unchanged: true, redacted: [] as string[] };
    }
    const at = new Date();
    const updated = await this.prisma.$transaction(async (tx) => {
      const row = await tx.endpoint.update({
        where: { id },
        data: { billingExclusion: b.exclusion as string, billingExclusionNote: note, billingExclusionAt: b.exclusion === 'none' ? null : at },
        select: { billingExclusion: true, billingExclusionNote: true, billingExclusionAt: true },
      });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'ENDPOINT_BILLING_EXCLUSION_CHANGED', actorId: actor.userId, actorIp: actor.ip,
          tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
          resource: 'endpoint', resourceId: id,
          meta: { before: before.exclusion, after: b.exclusion, noteChanged: (before.note ?? null) !== note, noteRedacted: redacted },
        }),
      });
      return row;
    });
    return { endpointId: id, ...updated, unchanged: false, redacted };
  }

  /** 0.279 (§286): Settings → Inventory state. Platform Admin (the guard, and again here). */
  async inventorySettings(actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    const days = await readInventoryStaleDays(this.prisma);
    return {
      staleDays: days,
      bounds: { min: INVENTORY_STALE_DAYS_MIN, max: INVENTORY_STALE_DAYS_MAX, default: INVENTORY_STALE_DAYS_DEFAULT },
      // The stale threshold is never shorter than this: it is whole days.
      heartbeatStaleMinutes: HEARTBEAT_STALE_MS / 60_000,
    };
  }

  /** PUT the stale threshold (whole days, 1–3650). Audited with before and after, in the same transaction. */
  async setInventorySettings(actor: ActorContext, body: unknown) {
    this.acl.assertPlatformAdmin(actor);
    const v = body && typeof body === 'object' ? (body as { staleDays?: unknown }).staleDays : undefined;
    if (!validStaleDays(v)) {
      throw new BadRequestException({ code: 'BAD_INVENTORY_SETTING', message: `staleDays must be a whole number of days from ${INVENTORY_STALE_DAYS_MIN} to ${INVENTORY_STALE_DAYS_MAX}` });
    }
    const before = await readInventoryStaleDays(this.prisma);
    if (before !== v) {
      await this.prisma.$transaction(async (tx) => {
        await tx.platformSettings.upsert({ where: { id: 'singleton' }, update: { inventoryStaleDays: v }, create: { id: 'singleton', inventoryStaleDays: v } });
        await tx.activityLog.create({
          data: this.audit.entry({
            actorId: actor.userId, actorIp: actor.ip, action: 'INVENTORY_STATE_SETTING_CHANGED',
            resource: 'platform_settings', resourceId: 'singleton', meta: { staleDays: { before, after: v } },
          }),
        });
      });
    }
    return this.inventorySettings(actor);
  }

  /**
   * 0.283 (§290, dm.duplicate-detection): the archive path for a computer a
   * person confirmed was replaced by `newerId` (DeviceDuplicatesService.confirm
   * is the one caller). What archive does — status ARCHIVED, retiredReason
   * `replaced`, retiredAt, every standing grant revoked, ENDPOINT_ARCHIVED
   * audited with the reason, the people who lost it told — plus the link
   * `replacedById`, all in ONE transaction with the caller's own writes
   * (`within`: the suggestion's decision, its audit row, the change history),
   * so a computer is never retired without its link and its audit rows, and a
   * suggestion is never confirmed without the retirement. computers:remove on
   * the computer, as archive. The update is conditional (still not archived,
   * still in the same customer); anything else is a 409 and nothing changes.
   * Nothing is deleted except the retired computer's grants, as archive does.
   */
  async retireAsReplaced(
    actor: ActorContext, id: string, newerId: string,
    within: (tx: Prisma.TransactionClient) => Promise<void>,
  ) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_REMOVE);
    this.acl.assertCapability(actor, CAP.COMPUTERS_REMOVE);
    if (id === newerId) throw new BadRequestException({ code: 'BAD_REPLACEMENT', message: 'A computer cannot replace itself' });
    const grantees = (await this.prisma.computerAccess.findMany({ where: { endpointId: id }, select: { userId: true } })).map((g) => g.userId);
    const reason: RetiredReason = 'replaced';
    await this.prisma.$transaction(async (tx) => {
      const n = await tx.endpoint.updateMany({
        where: { id, customerId: existing.customerId, status: { not: 'ARCHIVED' } },
        data: { status: 'ARCHIVED', retiredReason: reason, retiredAt: new Date(), replacedById: newerId },
      });
      if (n.count !== 1) throw new ConflictException({ code: 'SUGGESTION_STALE', message: 'This computer is already retired or has moved; nothing was changed.' });
      await tx.computerAccess.deleteMany({ where: { endpointId: id } });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'ENDPOINT_ARCHIVED', actorId: actor.userId, actorIp: actor.ip,
          tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
          resource: 'endpoint', resourceId: id, meta: { reason, replacedById: newerId },
        }),
      });
      await within(tx);
    });
    if (existing.customerId) {
      await emitLosses(this.revocations, await peopleOfComputer(this.prisma, existing.customerId, id, grantees), 'computer_archived', actor);
    }
  }

  /**
   * Accept the new device secret a computer has been heartbeating with since
   * its bound one stopped matching. See EnrollmentService.recordCandidateSecret.
   *
   * This is the operator standing in for a claim token: the alternative is
   * re-running the installer at the machine, which is exactly what someone
   * cannot do when the machine they would connect to is the one locked out.
   * It refuses a candidate that is stale (the machine is not offering it now)
   * or conflicted (two different secrets were offered for this RustDesk ID).
   */
  async acceptDeviceSecret(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.admitWrite(actor, id);

    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: id },
      select: {
        id: true, candidateSecretHash: true, candidateSecretSeenAt: true,
        candidateSecretIp: true, candidateSecretConflict: true, candidatePassword: true,
        retiredSecretHash: true,
      },
    });
    if (!node?.candidateSecretHash || !node.candidateSecretSeenAt) {
      throw new BadRequestException('This device is not offering a new device secret');
    }
    if (Date.now() - node.candidateSecretSeenAt.getTime() >= CANDIDATE_LIVE_MS) {
      throw new BadRequestException(
        'The new device secret has not been seen recently. Make sure the device is on, wait for its next heartbeat, and try again.',
      );
    }
    // 0.201.0 (§198): never the secret a rotation retired (the heartbeat does
    // not record it as a candidate; this holds even if one was).
    if (node.retiredSecretHash && node.retiredSecretHash === node.candidateSecretHash) {
      throw new ConflictException('This device is offering the device secret a rotation retired. It is not accepted again: re-run the installer on the computer from an enrollment link made for it.');
    }
    if (node.candidateSecretConflict) {
      throw new ConflictException(
        'More than one new device secret has been offered for this RustDesk ID, so it is not safe to accept either. ' +
        'Re-run the installer on the computer from an enrollment link made for it.',
      );
    }

    // Conditional on the candidate still being the one checked above, so a
    // heartbeat replacing it between the read and the write cannot slip a
    // different secret through.
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, candidateSecretHash: node.candidateSecretHash, candidateSecretConflict: false },
      data: {
        agentSecretHash: node.candidateSecretHash,
        agentSecretSetAt: new Date(),
        // 0.215 (§210): another secret is another enrolment; approvals naming
        // the old identity no longer cover this computer.
        enrolmentSecretSha256: null,
        // 0.201.0 (§198): a rotation proposed under the secret this replaces is moot.
        pendingSecretHash: null, pendingSecretAt: null,
        candidateSecretHash: null, candidateSecretSeenAt: null, candidateSecretFirstAt: null,
        candidateSecretIp: null, candidateSecretConflict: false, candidatePassword: null,
        // The password the machine reported alongside this secret is the one
        // RustDesk is using now. Keeping the old one is what made Connect
        // answer "wrong password" after an accepted reinstall.
        ...(node.candidatePassword ? { permanentPassword: node.candidatePassword } : {}),
      },
    });
    if (r.count !== 1) throw new ConflictException('The offered secret changed while accepting it. Reload and try again.');

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_DEVICE_SECRET_ACCEPTED', resource: 'endpoint', resourceId: id,
      meta: { offeredFrom: node.candidateSecretIp, passwordUpdated: !!node.candidatePassword },
    });
    return { accepted: true, passwordUpdated: !!node.candidatePassword };
  }

  /**
   * Ask this computer's agent to rotate its device secret (0.201, §198;
   * enrollment/secret-rotation.ts). Whoever may edit the computer may ask —
   * the same right as rotating its RustDesk password or accepting a new
   * device secret, and like them no step-up: this takes access away from a
   * leaked secret, it releases nothing. The agent makes the new secret
   * itself at its next heartbeat; the server never holds it, and nothing
   * here or in the answer carries a secret or a digest. Asking twice is one
   * request.
   */
  async requestSecretRotation(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.admitWrite(actor, id);
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: id },
      select: { id: true, agentSecretHash: true, secretRotationProtocol: true, secretRotationRequestedAt: true },
    });
    const refusal = rotationRefusal(node);
    if (refusal || !node) throw new BadRequestException(refusal ?? { code: 'NO_DEVICE_SECRET', message: 'This computer has no device secret to rotate.' });
    if (node.secretRotationRequestedAt) return { requested: true, requestedAt: node.secretRotationRequestedAt, alreadyRequested: true };
    const requestedAt = new Date();
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, secretRotationRequestedAt: null },
      data: { secretRotationRequestedAt: requestedAt, secretRotationRequestedById: actor.userId },
    });
    if (r.count !== 1) throw new ConflictException('A rotation was asked for at the same moment. Reload and try again.');
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED', resource: 'endpoint', resourceId: id,
    });
    return { requested: true, requestedAt, alreadyRequested: false };
  }

  /**
   * Withdraw a rotation that has not completed (0.201, §198). A digest the
   * agent already proposed goes with it, so its confirm is refused and the
   * agent keeps the secret it has. A rotation that completed is not undone:
   * there is nothing to cancel.
   */
  async cancelSecretRotation(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.admitWrite(actor, id);
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: id },
      select: { id: true, secretRotationRequestedAt: true, pendingSecretHash: true },
    });
    if (!node?.secretRotationRequestedAt) return { canceled: false };
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, secretRotationRequestedAt: node.secretRotationRequestedAt },
      data: { secretRotationRequestedAt: null, secretRotationRequestedById: null, pendingSecretHash: null, pendingSecretAt: null },
    });
    if (r.count !== 1) return { canceled: false };
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_DEVICE_SECRET_ROTATION_CANCELED', resource: 'endpoint', resourceId: id,
      meta: { proposed: !!node.pendingSecretHash },
    });
    return { canceled: true };
  }

  async addTag(actor: ActorContext, id: string, tag: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    try {
      await this.prisma.endpointTag.create({ data: { endpointId: id, tag } });
    } catch {
      throw new ConflictException('Tag already exists');
    }
  }

  async removeTag(actor: ActorContext, id: string, tag: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.prisma.endpointTag.deleteMany({ where: { endpointId: id, tag } });
  }

  /**
   * Another name a computer is known by (0.68 gave it a console control):
   * searchable as `alias:`. Trimmed, not blank, at most ALIASES_PER_COMPUTER,
   * no duplicate ignoring case, and audited.
   */
  async addAlias(actor: ActorContext, id: string, alias: string, isPrimary = false) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    const value = alias.trim();
    if (!value) throw new BadRequestException({ code: 'ALIAS_REQUIRED', message: 'An alias cannot be blank.' });
    const current = await this.prisma.endpointAlias.findMany({ where: { endpointId: id }, select: { alias: true } });
    if (current.some((a) => a.alias.toLowerCase() === value.toLowerCase())) {
      throw new ConflictException({ code: 'ALIAS_EXISTS', message: `This device already has the alias "${value}".` });
    }
    if (current.length >= ALIASES_PER_COMPUTER) {
      throw new BadRequestException({ code: 'TOO_MANY_ALIASES', message: `A device can have at most ${ALIASES_PER_COMPUTER} aliases.` });
    }
    if (isPrimary) {
      await this.prisma.endpointAlias.updateMany({ where: { endpointId: id, isPrimary: true }, data: { isPrimary: false } });
    }
    const row = await this.prisma.endpointAlias.create({ data: { endpointId: id, alias: value, isPrimary } });
    await this.audit.log({
      action: 'ENDPOINT_UPDATED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
      resource: 'endpoint', resourceId: id, meta: { aliasAdded: value },
    });
    return row;
  }

  async removeAlias(actor: ActorContext, id: string, aliasId: string) {
    const existing = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    const row = await this.prisma.endpointAlias.findFirst({ where: { id: aliasId, endpointId: id }, select: { alias: true } });
    await this.prisma.endpointAlias.deleteMany({ where: { id: aliasId, endpointId: id } });
    if (row) {
      await this.audit.log({
        action: 'ENDPOINT_UPDATED', actorId: actor.userId, actorIp: actor.ip,
        tenantId: existing.tenantId ?? undefined, customerId: existing.customerId ?? undefined,
        resource: 'endpoint', resourceId: id, meta: { aliasRemoved: row.alias },
      });
    }
  }

  // ── Credentials ───────────────────────────────────────────────────────────

  /**
   * The per-computer half of authorizeConnect, for the operations that hand
   * out or replace a computer's credential. `computers:edit` alone is a
   * business-wide capability; without this, a Business User who had been
   * granted no access to a machine could still reveal its permanent password
   * and connect with it. Owners and Platform Admins reach everything in scope.
   */
  private async assertComputerReachable(actor: ActorContext, endpointId: string): Promise<void> {
    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id: endpointId }, select: { id: true, accessMode: true, customerId: true },
    });
    // Shared with authorizeConnect so expiry, schedules and technician
    // computer lists apply to credential reveal and rotation exactly as they
    // do to connecting.
    if (!endpoint || !(await this.acl.canReachEndpoint(actor, endpoint, undefined, CAP.COMPUTERS_EDIT))) {
      throw new ForbiddenException('You have not been given access to this device');
    }
  }

  async setPassword(actor: ActorContext, id: string, password: string | null): Promise<void> {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.refuseMsaManaged(id);
    await this.assertComputerReachable(actor, id);
    await this.admitWrite(actor, id);

    const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId: id }, select: { id: true } });
    if (!node) throw new NotFoundException('No RustDesk node linked to this device');
    await this.prisma.rustdeskNode.update({
      where: { id: node.id },
      data: { permanentPassword: password ? this.encryptPassword(password) : null },
    });
  }

  /**
   * Who may reveal this computer's password. Separate so the controller can
   * run it BEFORE asking for step-up: someone with no access is refused
   * outright, not asked to re-authenticate first and refused after.
   */
  async assertPasswordAccess(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.refuseMsaManaged(id);
    await this.assertComputerReachable(actor, id);
    // 0.162 (§153): the permanent password is a fallback, handed out only
    // where the remote access policy allows it. Nobody bypasses it: not a
    // Business Owner, not a Platform Admin. Asked before admission and
    // before the step-up, so a refusal costs nothing and asks nothing.
    const fallback = await this.remoteAccess.forEndpoint(id);
    if (fallback.value !== 'allowed') {
      await this.audit.log({
        tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'ENDPOINT_PASSWORD_FALLBACK_REFUSED', resource: 'endpoint', resourceId: id,
        meta: { via: 'reveal', source: fallback.source },
      });
      throw new ForbiddenException({ code: 'PASSWORD_FALLBACK_OFF', message: FALLBACK_OFF_MESSAGE });
    }
    await this.admitWrite(actor, id);
    return endpoint;
  }

  /**
   * 0.162 (§153): durable evidence that this computer's permanent password
   * left the server. Written after the release's audit row and before the
   * password is decrypted for the response: if it cannot be written, the
   * request fails and nothing is handed out.
   */
  private async recordDisclosure(endpointId: string) {
    await this.prisma.rustdeskNode.updateMany({ where: { endpointId }, data: { passwordDisclosedAt: new Date() } });
  }

  /**
   * 0.72 (Managed Secure Access, §82): once a Platform Admin verified a
   * computer as managed, its RustDesk password is one nobody is told, and
   * the stored legacy password is not a way in. Reveal and the legacy
   * Connect paths refuse it (409 MSA_MANAGED); rolling it back to Legacy
   * restores both. A computer that is only Managed (pending) keeps Legacy.
   */
  async msaLegacyRefused(endpointId: string): Promise<boolean> {
    return legacyRefused(await this.prisma.msaManagedComputer.findUnique({ where: { endpointId }, select: { verifiedAt: true } }));
  }

  private async refuseMsaManaged(endpointId: string) {
    if (await this.msaLegacyRefused(endpointId)) throw new ConflictException({ code: 'MSA_MANAGED', message: LEGACY_REFUSED_MESSAGE });
  }

  /** Whether this person has an active authenticator (TOTP) enrolled. */
  async userHasMfa(userId: string): Promise<boolean> {
    return (await this.prisma.userMfaMethod.count({ where: { userId, type: 'TOTP', isActive: true } })) > 0;
  }

  async getPassword(actor: ActorContext, id: string): Promise<string | null> {
    const endpoint = await this.assertPasswordAccess(actor, id);

    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: id }, select: { permanentPassword: true },
    });
    if (!node?.permanentPassword) return null;

    await this.audit.logOrFail({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: id,
    });
    await this.recordDisclosure(id);
    return this.decryptPassword(node.permanentPassword);
  }

  /**
   * A SHA-256 of each computer's current password, keyed by endpoint id —
   * so offboarding can warn that several computers share one password
   * (rotating one leaves the rest). The passwords themselves never leave
   * this method, and the digests never leave the server.
   */
  async credentialFingerprints(endpointIds: string[]): Promise<Map<string, string>> {
    const nodes = await this.prisma.rustdeskNode.findMany({
      where: { endpointId: { in: endpointIds }, permanentPassword: { not: null } },
      select: { endpointId: true, permanentPassword: true },
    });
    const out = new Map<string, string>();
    for (const n of nodes) {
      if (!n.endpointId || !n.permanentPassword) continue;
      try {
        out.set(n.endpointId, crypto.createHash('sha256').update(this.decryptPassword(n.permanentPassword)).digest('hex'));
      } catch { /* undecryptable: cannot compare, so say nothing */ }
    }
    return out;
  }

  /**
   * Stage a credential rotation. A fresh password is generated, encrypted and
   * parked as `pendingPassword`; the endpoint applies it on its next
   * heartbeat and confirms with a digest. The old password stays valid until
   * that confirmation, so Connect keeps working throughout.
   */
  async rotateCredential(actor: ActorContext, endpointId: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.assertComputerReachable(actor, endpointId);
    await this.admitWrite(actor, endpointId);
    const planned = await this.linuxRotationPlan(actor, endpointId); // 0.309 (§313)
    if (planned) return planned;
    await this.refuseOnReadOnlyAgent(endpointId, 'Rotating the password from the console');
    await this.refuseOnStandardAgent(endpointId, 'Rotating the password from the console', 'rotate');

    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId }, select: { id: true, agentSecretHash: true },
    });
    if (!node) throw new NotFoundException('No RustDesk node linked to this device');
    // The staged password is handed to whoever heartbeats as this RustDesk ID.
    // Without a bound device secret that is anyone who knows the ID.
    if (!node.agentSecretHash) {
      throw new BadRequestException(
        'This device has no device secret yet. Re-run its installer before rotating its password.',
      );
    }

    // 0.72: a managed computer's RustDesk password is the agent's (§82).
    const managed = await this.prisma.msaManagedComputer.findUnique({ where: { endpointId }, select: { state: true } });
    if (managed && managed.state !== 'pending') {
      throw new ConflictException({ code: 'MSA_MANAGED', message: 'This device is in Managed Secure Access: its password is set by the agent. Roll it back to Legacy to rotate it.' });
    }

    await this.stagePendingPassword(node.id);
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resource: 'endpoint', resourceId: endpointId,
    });
    return { success: true, status: 'PENDING' };
  }

  /**
   * 0.309 (§313, the owner's decision of 2026-12-28): a Linux computer whose
   * management worker has checked in rotates through linux.rustdesk.rotate@1,
   * a plan its approvers sign; the worker draws the password. Null otherwise,
   * and the read-only refusal stands.
   */
  private async linuxRotationPlan(actor: ActorContext, endpointId: string) {
    const lx = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, linuxWorkerSeenAt: true } });
    if (!lx || !isLinuxPlatform(lx.platform) || !lx.linuxWorkerSeenAt) return null;
    return (await this.actions?.linuxRustdeskRotation(actor, endpointId)) ?? null;
  }

  /**
   * 0.315.1 (ra.linux-reinstall, §325; changed in 0.315.1 at the owner's
   * decision of 2026-12-28): Reinstall RustDesk on a Linux computer whose
   * management worker reports linux.rustdesk.reinstall@1. The same rights as
   * a rotation; the plan (from the signed release, two approvers) is made by
   * local-admin/ through ActionsService. Anything else is refused in words.
   */
  async reinstallLinuxRustdesk(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.assertComputerReachable(actor, endpointId);
    await this.admitWrite(actor, endpointId);
    const lx = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, linuxWorkerSeenAt: true, linuxWorkerActions: true } });
    if (!lx || !isLinuxPlatform(lx.platform)) throw new BadRequestException({ code: 'NOT_LINUX', message: 'Reinstalling RustDesk from the console this way is for Linux computers; a Windows computer reinstalls its agent and RustDesk with Reinstall agent.' });
    if (!lx.linuxWorkerSeenAt || !lx.linuxWorkerActions.includes(`${LINUX_RUSTDESK_REINSTALL.id}@${LINUX_RUSTDESK_REINSTALL.version}`)) {
      throw new ConflictException({ code: 'LINUX_WORKER_NEEDED', message: 'Reinstalling RustDesk from the console needs the Linux management worker (install.sh --worker), 0.315.1 or later, reporting it; the Linux agent itself only reports.' });
    }
    const r = await this.actions?.linuxRustdeskReinstall(actor, endpointId);
    if (!r) throw new ServiceUnavailableException({ code: 'NOT_AVAILABLE', message: 'Reinstalling RustDesk is not available on this server.' });
    return r;
  }

  /** The one place a rotation is staged: a fresh password, sealed, parked as pendingPassword for the heartbeat. */
  private async stagePendingPassword(nodeId: string) {
    const rnd = crypto.randomBytes(24).toString('base64')
      .replace(/[+/=]/g, '')
      .slice(0, 20);
    await this.prisma.rustdeskNode.update({
      where: { id: nodeId },
      // 0.162 (§153): requested now, not yet handed to the device.
      data: { pendingPassword: this.encryptPassword(rnd), pendingPasswordAt: new Date(), rotationRequestedAt: new Date(), rotationDeliveredAt: null },
    });
  }

  /**
   * 0.72 (Managed Secure Access): the existing rotation path, staged by the
   * system rather than a person — on rollback to Legacy, and when a managed
   * test session on a computer still in Managed (pending) ended with a
   * password nobody is told. The heartbeat holds it until the computer's
   * managed state allows it (msa/managed.ts rotationHeld), then hands it
   * over and the computer confirms it exactly as for a console rotation.
   * Audited as ENDPOINT_CREDENTIAL_ROTATION_STAGED with the reason.
   */
  async stageRotationForMsa(endpointId: string, actorId: string | null, reason: 'msa_rollback' | 'msa_session_ended'): Promise<boolean> {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { tenantId: true, customerId: true, rustdeskNode: { select: { id: true, agentSecretHash: true } } },
    });
    if (!ep?.rustdeskNode?.agentSecretHash) return false;
    await this.stagePendingPassword(ep.rustdeskNode.id);
    await this.audit.log({
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: actorId ?? undefined,
      action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resource: 'endpoint', resourceId: endpointId, meta: { source: reason },
    });
    return true;
  }

  /**
   * 0.194 (§182): rotate after use. The rotate-after-use sweep found this
   * computer's permanent password handed out `holdHours` ago with no rotation
   * since; stage one through the same staging as a console rotation, so the
   * password that left stops working once the device acknowledges the new one.
   *
   * One conditional write, from the facts the sweep read: no rotation staged,
   * the same last release, no acknowledgement since it, a device secret. A
   * release or a staging in between makes it a no-op. Then
   * ENDPOINT_CREDENTIAL_ROTATION_STAGED (source after_use) with logOrFail; if
   * that cannot be written, the staging is taken back (conditional on the
   * password it staged). The password is never logged or audited.
   */
  async stageRotationAfterUse(endpointId: string, f: { nodeId: string; disclosedAt: Date; requestedBefore: Date | null; holdHours: number; source: string }): Promise<boolean> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { tenantId: true, customerId: true } });
    if (!ep) return false;
    const sealed = this.encryptPassword(crypto.randomBytes(24).toString('base64').replace(/[+/=]/g, '').slice(0, 20));
    const now = new Date();
    const staged = await this.prisma.rustdeskNode.updateMany({
      where: {
        id: f.nodeId, endpointId, pendingPassword: null, passwordDisclosedAt: f.disclosedAt, agentSecretHash: { not: null },
        OR: [{ rotationAckAt: null }, { rotationAckAt: { lt: f.disclosedAt } }],
      },
      data: { pendingPassword: sealed, pendingPasswordAt: now, rotationRequestedAt: now, rotationDeliveredAt: null },
    });
    if (staged.count !== 1) return false;
    try {
      await this.audit.logOrFail({
        tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined,
        action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resource: 'endpoint', resourceId: endpointId,
        meta: { source: 'after_use', holdHours: f.holdHours, policy: f.source, disclosedAt: f.disclosedAt.toISOString() },
      });
    } catch (e) {
      await this.prisma.rustdeskNode.updateMany({ where: { id: f.nodeId, pendingPassword: sealed, rotationDeliveredAt: null }, data: { pendingPassword: null, pendingPasswordAt: null, rotationRequestedAt: f.requestedBefore } });
      throw e;
    }
    return true;
  }

  /**
   * 0.207 (§201): a rotation staged because a person who was handed this
   * computer's permanent password lost access (RevocationRotationService).
   * The same staging as stageRotationAfterUse, one conditional write: no
   * rotation staged, a device secret, and no acknowledgement since the last
   * disclosure to that person (`disclosedToPersonAt`, from their
   * ENDPOINT_PASSWORD_REVEALED rows). Then ENDPOINT_CREDENTIAL_ROTATION_STAGED
   * (source access_revoked, the trigger and the person's id) with logOrFail;
   * if that cannot be written, the staging is taken back (conditional on the
   * password it staged) and the error is thrown, so nothing is staged that
   * the audit log does not show. The password is never logged or audited.
   *
   * Returns false when the conditional write matched nothing (staged or
   * acknowledged in between).
   */
  async stageRotationAfterRevocation(
    endpointId: string,
    f: { nodeId: string; disclosedToPersonAt: Date; requestedBefore: Date | null; subjectUserId: string; trigger: string; actorId: string | null },
  ): Promise<{ staged: boolean; stagedAt: Date | null }> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { tenantId: true, customerId: true } });
    if (!ep) return { staged: false, stagedAt: null };
    const sealed = this.encryptPassword(crypto.randomBytes(24).toString('base64').replace(/[+/=]/g, '').slice(0, 20));
    const now = new Date();
    const staged = await this.prisma.rustdeskNode.updateMany({
      where: {
        id: f.nodeId, endpointId, pendingPassword: null, agentSecretHash: { not: null },
        OR: [{ rotationAckAt: null }, { rotationAckAt: { lt: f.disclosedToPersonAt } }],
      },
      data: { pendingPassword: sealed, pendingPasswordAt: now, rotationRequestedAt: now, rotationDeliveredAt: null },
    });
    if (staged.count !== 1) return { staged: false, stagedAt: null };
    try {
      await this.audit.logOrFail({
        tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: f.actorId ?? undefined,
        action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resource: 'endpoint', resourceId: endpointId,
        meta: { source: 'access_revoked', trigger: f.trigger, subjectUserId: f.subjectUserId, disclosedAt: f.disclosedToPersonAt.toISOString() },
      });
    } catch (e) {
      await this.prisma.rustdeskNode.updateMany({ where: { id: f.nodeId, pendingPassword: sealed, rotationDeliveredAt: null }, data: { pendingPassword: null, pendingPasswordAt: null, rotationRequestedAt: f.requestedBefore } });
      throw e;
    }
    return { staged: true, stagedAt: now };
  }

  // ── Connecting ────────────────────────────────────────────────────────────

  /**
   * The single authorization decision behind every remote connection.
   *
   * Order matters: business scope first (can this actor see this computer at
   * all), then the connect capability, then the per-computer grant.
   */
  async authorizeConnect(
    actor: ActorContext,
    endpointId: string,
    opts: ConnectOptions = {},
  ): Promise<ConnectDecision> {
    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { id: true, customerId: true, tenantId: true, accessMode: true, status: true, deviceClass: true, sessionEnforcement: true },
    });
    if (!endpoint) return { ok: false, reason: 'endpoint_not_found' };

    // 0.57 (§70): nothing connects to a computer in the unassigned pool. Only
    // a Platform Admin can see one; adopting it is the way out.
    if (isUnassigned(endpoint)) {
      return { ok: false, reason: 'endpoint_unassigned', status: 'denied', message: UNASSIGNED_MESSAGE };
    }

    if (!actor.isPlatformAdmin) {
      if (!actor.businessId || endpoint.customerId !== actor.businessId) {
        return { ok: false, reason: 'wrong_business' };
      }
      // A disabled business cannot be connected into.
      const business = await this.prisma.customer.findUnique({
        where: { id: endpoint.customerId },
        select: { isActive: true, isArchived: true },
      });
      if (!business?.isActive || business.isArchived) return { ok: false, reason: 'business_disabled' };
    }

    if (endpoint.status === 'ARCHIVED') return { ok: false, reason: 'endpoint_archived' };

    // 0.72 (§82): a verified Managed Secure Access computer has no legacy
    // password to launch with. Connect for managed computers is step 5.
    if (opts.managed !== true) {
      if (await this.msaLegacyRefused(endpoint.id)) return { ok: false, reason: 'msa_managed', status: 'denied', message: LEGACY_REFUSED_MESSAGE };
    } else if (!(await this.msaLegacyRefused(endpoint.id))) {
      return { ok: false, reason: 'msa_not_managed', status: 'denied', message: 'This device is not a verified Managed Secure Access device: use the ordinary Connect.' };
    }

    // Business members and admins need computers:connect, as before. A
    // technician is decided by the launch policy below: a preset grants no
    // computers:connect at all, and a custom assignment's connect is honoured
    // only on the computers that same assignment covers.
    if (!actor.technician && !this.acl.can(actor, CAP.COMPUTERS_CONNECT)) {
      // 403 with a reason, as the route guard gave before 0.23: business
      // scope has already passed, so this reveals nothing about existence.
      return { ok: false, reason: 'missing_connect_permission', status: 'denied', message: 'Your role in this customer does not include Remote connect.' };
    }

    // Owners/admins: anything in scope. Technicians: their assignment's
    // computers. Business Users: an active (dated, scheduled) grant or a
    // COMPANY_WIDE computer. One decision, in AccessControlService.
    const reachCap = actor.technician ? CAP.COMPUTERS_VIEW : CAP.COMPUTERS_CONNECT;
    if (!(await this.acl.canReachEndpoint(actor, endpoint, undefined, reachCap))) {
      return { ok: false, reason: actor.technician ? 'outside_technician_assignment' : 'no_access' };
    }

    // v0.23 launch policy: pause, protected classes, per-mode enforcement.
    const mode = opts.mode ?? 'control';
    const decision = await this.policy.evaluateLaunch(actor, endpoint, mode, { via: opts.via ?? 'browser', technicianDeviceId: null, ...(opts.managed === true ? { managed: true as const } : {}) });
    if (!decision.ok) {
      await this.audit.log({
        tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'PRIVILEGED_WORK_DENIED', resource: 'endpoint', resourceId: endpoint.id,
        meta: { stage: opts.stage ?? 'authorize', mode, reason: decision.reason },
      });
      return { ok: false, reason: decision.reason, message: decision.message, status: decision.status };
    }

    // 0.162 (§153): the permanent password is a fallback, handed out only
    // where the remote access policy allows it — for members, custom
    // assignments and Platform Admins alike. Off, the launch goes ahead
    // without it, as a preset launch does (a device installed by Rem0te then
    // signs in only with a password someone already knows).
    let revealCredential = decision.revealCredential;
    let fallbackRefused = false;
    if (revealCredential && opts.managed !== true && (await this.remoteAccess.forEndpoint(endpoint.id)).value !== 'allowed') {
      revealCredential = false;
      fallbackRefused = true;
    }

    if (opts.credentialGate && revealCredential && opts.managed !== true) {
      const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { permanentPassword: true } });
      if (node?.permanentPassword) await opts.credentialGate();
    }

    // Count it, atomically, against the identity's fleet limits — once per
    // launch, at the point the launch credential is minted.
    if (opts.admit) {
      const admitted = await this.abuse.admit({
        identity: `user:${actor.userId}`, tier: decision.tier, kind: 'LAUNCH',
        endpointId: endpoint.id, customerId: endpoint.customerId, entryPoint: opts.admit,
      });
      if (!admitted.ok) return { ok: false, reason: admitted.reason, message: admitted.message, status: 'denied' };
    }
    return { ok: true, mode, revealCredential, path: decision.path, maxSessionMinutes: decision.maxSessionMinutes, ...(fallbackRefused ? { fallbackRefused: true } : {}) };
  }

  /**
   * Count work on a computer against the actor's fleet limits: WRITE for a
   * state-changing command or a credential change/release, EVIDENCE for
   * read-only collection (inventory, event logs). Same counter as launches, so
   * forty small jobs across forty computers trip the same cap one big job would.
   */
  /** The fleet-abuse admission every console write passes (public for the 0.34 agent-upgrade routes). */
  async admitWrite(actor: ActorContext, endpointId: string, kind: 'WRITE' | 'EVIDENCE' = 'WRITE') {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true, tenantId: true } });
    // 0.57 (§70): no write reaches an unassigned computer — no password
    // reveal, set or rotation, reinstall, agent update or migration. Reading
    // (EVIDENCE: inventory, event logs) is how it is inspected.
    if (ep && kind === 'WRITE') assertAssigned(ep);
    const customerId = ep?.customerId ?? null;
    const r = await this.abuse.admit({
      identity: `user:${actor.userId}`, tier: this.policy.tierFor(actor, endpointId), kind,
      endpointId, customerId, entryPoint: 'ui',
    });
    if (!r.ok) throw new ForbiddenException({ code: r.reason.toUpperCase(), message: r.message });
  }

  /** Throw the decision as a 403 the UI can explain, or the indistinguishable 404. */
  private refuse(d: Extract<ConnectDecision, { ok: false }>): never {
    if (d.message) throw new ForbiddenException({ code: d.reason.toUpperCase(), status: d.status, message: d.message });
    // Deliberately indistinguishable from "does not exist" — probing another
    // business's ids must not reveal whether they are real.
    throw new NotFoundException('Computer not found');
  }

  /** authorizeConnect for callers outside this service (the launcher). */
  async canConnect(actor: ActorContext, endpointId: string, opts: ConnectOptions = {}): Promise<ConnectDecision> {
    return this.authorizeConnect(actor, endpointId, opts);
  }

  /**
   * Mint a short-lived, single-use ConnectionGrant. The browser only ever
   * holds the opaque token; the launcher redeems it over authenticated HTTPS
   * to obtain the actual RustDesk credentials.
   */
  async createConnectionGrant(actor: ActorContext, endpointId: string, mode: LaunchMode = 'control', credentialGate?: () => Promise<void>) {
    const authz = await this.authorizeConnect(actor, endpointId, { mode, admit: 'ui', stage: 'grant', credentialGate });
    if (!authz.ok) {
      await this.audit.log({
        tenantId: actor.tenantId ?? undefined, customerId: actor.businessId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'CONNECTION_GRANT_DENIED', resource: 'endpoint', resourceId: endpointId,
        meta: { denied: authz.reason },
      });
      this.refuse(authz);
    }

    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id: endpointId }, select: { tenantId: true, customerId: true },
    });

    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const expiresAt = new Date(Date.now() + 90_000);

    const grant = await this.prisma.connectionGrant.create({
      data: {
        tokenHash,
        tenantId: endpoint?.tenantId ?? actor.tenantId!,
        userId: actor.userId,
        endpointId,
        expiresAt,
        createdByIp: actor.ip ?? null,
        launchMode: mode,
      },
      select: { id: true, expiresAt: true },
    });

    await this.audit.logOrFail({
      tenantId: endpoint?.tenantId ?? undefined, customerId: endpoint?.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'CONNECTION_GRANT_CREATED', resource: 'connection_grant', resourceId: grant.id,
      meta: { endpointId, mode, path: authz.path, credentialReleased: authz.revealCredential, ...(authz.fallbackRefused ? { fallbackRefused: true } : {}) },
    });
    return { grantId: grant.id, token, expiresAt: grant.expiresAt };
  }

  /**
   * Redeem a grant. Re-runs the full authorization check — access may have
   * been revoked in the seconds between minting and redemption.
   */
  async redeemConnectionGrant(rawToken: string, actorIp: string | undefined) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const grant = await this.prisma.connectionGrant.findUnique({
      where: { tokenHash },
      include: {
        endpoint: {
          include: {
            rustdeskNode: { select: { rustdeskId: true, permanentPassword: true } },
            customer: { select: { id: true, name: true } },
          },
        },
        user: { select: { id: true, email: true, status: true, isPlatformAdmin: true } },
      },
    });
    if (!grant) throw new NotFoundException('Grant not found');
    if (grant.usedAt) throw new NotFoundException('Grant already used');
    if (grant.expiresAt < new Date()) throw new NotFoundException('Grant expired');
    if (grant.user.status !== 'ACTIVE') throw new NotFoundException('Authorization no longer valid');

    // Rebuild the grantee's live context from the database rather than
    // trusting anything recorded at mint time — acting in the computer's own
    // business, so a technician assignment revoked, expired or outside its
    // schedule since the grant was minted stops the redemption here.
    const granteeActor = await this.liveActor(grant.userId, grant.tenantId, grant.endpoint.customerId, actorIp);
    if (!granteeActor) throw new NotFoundException('Authorization no longer valid');

    const authz = await this.authorizeConnect(granteeActor, grant.endpointId, { mode: grant.launchMode as LaunchMode, via: 'launcher', stage: 'redeem' });
    if (!authz.ok) {
      await this.audit.log({
        tenantId: grant.tenantId, customerId: grant.endpoint.customerId ?? undefined,
        actorId: grant.userId, actorIp,
        action: 'CONNECTION_GRANT_DENIED', resource: 'connection_grant', resourceId: grant.id,
        meta: { reason: authz.reason },
      });
      throw new NotFoundException('Authorization no longer valid');
    }

    const rdId = grant.endpoint.rustdeskNode?.rustdeskId;
    if (!rdId) throw new NotFoundException('Device is not enrolled');
    // A preset-backed launch never receives the permanent password: it would
    // outlive the grant and allow a direct reconnect the portal never sees.
    const password = authz.revealCredential && grant.endpoint.rustdeskNode?.permanentPassword
      ? this.decryptPassword(grant.endpoint.rustdeskNode.permanentPassword)
      : null;

    // Conditional update rather than update: the earlier read-test-write let
    // two simultaneous redemptions of one grant both succeed, which is the one
    // thing a single-use credential must not do.
    const claimed = await this.prisma.connectionGrant.updateMany({
      where: { id: grant.id, usedAt: null },
      data: { usedAt: new Date(), usedByIp: actorIp ?? null },
    });
    if (claimed.count === 0) throw new NotFoundException('Grant already used');
    await this.audit.logOrFail({
      tenantId: grant.tenantId, customerId: grant.endpoint.customerId ?? undefined,
      actorId: grant.userId, actorIp,
      action: 'CONNECTION_GRANT_REDEEMED', resource: 'connection_grant', resourceId: grant.id,
      meta: { endpointId: grant.endpointId, mode: grant.launchMode, credentialReleased: !!password },
    });
    if (password) {
      await this.audit.logOrFail({
        tenantId: grant.tenantId, customerId: grant.endpoint.customerId ?? undefined,
        actorId: grant.userId, actorIp,
        action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: grant.endpointId,
        meta: { via: 'launcher', grantId: grant.id, mode: grant.launchMode },
      });
      await this.recordDisclosure(grant.endpointId);
    }

    return {
      rustdeskId: rdId,
      password,
      mode: authz.mode,
      maxSessionMinutes: authz.maxSessionMinutes,
      computer: {
        id: grant.endpoint.id,
        name: grant.endpoint.name,
        hostname: grant.endpoint.hostname,
        businessName: grant.endpoint.customer?.name ?? null,
      },
    };
  }

  /**
   * A full ActorContext for a user with no request in hand, acting in
   * `businessId` — the shape every authorization helper takes. Null when the
   * user is not active.
   */
  async liveActor(userId: string, tenantId: string, businessId: string | null, ip?: string): Promise<ActorContext | null> {
    return this.actors.contextFor(userId, tenantId, businessId, ip);
  }


  /**
   * One-click Connect: returns the credentials the browser hands to the
   * launcher. Authorization is identical to the grant path.
   */
  async connectInfo(
    actor: ActorContext, endpointId: string,
    opts: {
      reuseSessionId?: string; supportRequestId?: string; mode?: LaunchMode; admit?: boolean;
      /**
       * Hand over the permanent password. Only the Connect script asks, and
       * only behind credentialGate; POST :id/connect never does — the browser
       * gets a single-use launcher grant instead.
       */
      releaseCredential?: boolean;
      credentialGate?: () => Promise<void>;
    } = {},
  ) {
    const mode = opts.mode ?? 'control';
    // A Connect script reusing the session its own click created is the same
    // launch, already counted when that click minted its grant. Only a real,
    // recent, still-pending session of this actor on this computer qualifies,
    // so an invented id cannot be used to dodge the count.
    let admit = opts.admit;
    if (admit && opts.reuseSessionId) {
      const prior = await this.prisma.supportSession.findFirst({
        where: { id: opts.reuseSessionId, endpointId, technicianId: actor.userId, status: 'LAUNCH_REQUESTED', createdAt: { gt: new Date(Date.now() - 10 * 60_000) } },
        select: { id: true },
      });
      if (prior) admit = false;
    }
    const authz = await this.authorizeConnect(actor, endpointId, {
      mode, admit: admit ? 'ui' : undefined, stage: 'connect',
      credentialGate: opts.releaseCredential ? opts.credentialGate : undefined,
    });
    if (!authz.ok) {
      await this.audit.log({
        tenantId: actor.tenantId ?? undefined, customerId: actor.businessId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: opts.releaseCredential ? 'ENDPOINT_PASSWORD_REVEALED' : 'CONNECTION_GRANT_DENIED', resource: 'endpoint', resourceId: endpointId,
        meta: { denied: authz.reason, stage: 'connect' },
      });
      this.refuse(authz);
    }

    const endpoint = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      include: {
        rustdeskNode: { select: { rustdeskId: true, permanentPassword: true } },
        customer: { select: { id: true, name: true } },
      },
    });
    if (!endpoint?.rustdeskNode?.rustdeskId) {
      throw new NotFoundException('Device is not yet enrolled to accept connections');
    }

    // Whether this launch carries the password, and — only when the caller
    // asked and passed the gate — the password itself. The reveal is
    // recorded before it is decrypted for the response, and a failed record
    // refuses the request.
    const credentialAvailable = authz.revealCredential && !!endpoint.rustdeskNode.permanentPassword;
    let password: string | null = null;
    if (credentialAvailable && opts.releaseCredential) {
      await this.audit.logOrFail({
        tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: endpointId,
        meta: { via: 'connect_script', mode },
      });
      await this.recordDisclosure(endpointId);
      password = this.decryptPassword(endpoint.rustdeskNode.permanentPassword!);
    }

    // Record the launch as a session — ONE per Connect.
    //
    // Releasing a credential is a launch request, not a connection: it was
    // recorded as CLIENT_OPENED with a start time until 0.20.0, so every
    // Connect click read as a session that had started, and the browser path
    // created up to three rows per click (POST /connect, the page's own
    // POST /sessions, then connect.cmd calling this again). The Connect
    // script now reuses the session the click created, and reports its own
    // progress against it with a token bound to that session alone.
    //
    // Best-effort: a bookkeeping failure must never stop someone connecting.
    let sessionId: string | null = null;
    try {
      if (opts.reuseSessionId) {
        const existing = await this.prisma.supportSession.findFirst({
          where: {
            id: opts.reuseSessionId, endpointId: endpoint.id, technicianId: actor.userId,
            status: 'LAUNCH_REQUESTED', createdAt: { gt: new Date(Date.now() - 10 * 60_000) },
          },
          select: { id: true },
        });
        sessionId = existing?.id ?? null;
      }
      if (!sessionId) {
        const now = new Date();
        const s = await this.prisma.supportSession.create({
          data: {
            tenantId: endpoint.tenantId!,
            customerId: endpoint.customerId,
            technicianId: actor.userId,
            endpointId: endpoint.id,
            isAdHoc: false,
            status: 'LAUNCH_REQUESTED',
            launchRequestedAt: now,
            statusSource: 'server',
            statusChangedAt: now,
            timingQuality: 'UNKNOWN',
            supportRequestId: opts.supportRequestId ?? null,
            events: { create: { event: 'launch_requested', source: 'server', occurredAt: now, dedupeKey: 'server:launch' } },
          },
          select: { id: true },
        });
        sessionId = s.id;
        // 0.171 (§161): what hbbs said about this computer at launch, from
        // the stale sweep's latest answer (never a live query on the Connect
        // path). A fact on the timeline; it changes no state.
        const t = this.remoteHealth.listFactsFor({ id: endpoint.id, lastSeenAt: null, hbbsSeenAt: endpoint.hbbsSeenAt, hasRustdesk: true }, Date.now()).transport;
        await this.sessionEvents.noteTransportAtLaunch(s.id, t.state, t.at);
      }
    } catch (e) {
      this.logger.warn(`Could not record support session for ${endpointId}: ${(e as Error).message}`);
    }

    return {
      rustdeskId: endpoint.rustdeskNode.rustdeskId,
      password,
      // True when this launch can sign in with the computer's password: the
      // Connect script will carry it (after step-up), as will a launcher grant.
      hasPassword: credentialAvailable,
      // 0.162 (§153): the remote access policy kept the password back.
      passwordFallbackOff: authz.fallbackRefused === true,
      mode,
      accessPath: authz.path,
      maxSessionMinutes: authz.maxSessionMinutes,
      sessionId,
      computer: {
        id: endpoint.id,
        name: endpoint.name,
        hostname: endpoint.hostname,
        businessName: endpoint.customer?.name ?? null,
      },
    };
  }

  /**
   * A support request may be linked to a Connect only by the technician who
   * holds it, in the same business as the computer. Returns the id to link,
   * or throws NotFound — a request id is never trusted from the URL alone.
   */
  async supportRequestForConnect(actor: ActorContext, requestId: string, endpointId: string): Promise<string> {
    const ep = await this.acl.assertEndpointInScope(actor, endpointId);
    const r = await this.prisma.supportRequest.findFirst({
      where: { id: requestId, customerId: ep.customerId ?? '__none__', claimedById: actor.userId, status: { in: ['CLAIMED', 'CONNECTING'] } },
      select: { id: true },
    });
    if (!r) throw new NotFoundException('Support request not found or not claimed by you');
    await this.prisma.supportRequest.updateMany({
      where: { id: r.id, status: 'CLAIMED' }, data: { status: 'CONNECTING', endpointId },
    });
    return r.id;
  }

  // ── Per-computer access grants ────────────────────────────────────────────

  async listAccess(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.USERS_VIEW);
    this.acl.assertCapability(actor, CAP.USERS_VIEW);

    return this.prisma.computerAccess.findMany({
      where: { endpointId },
      include: { user: { select: { id: true, email: true, firstName: true, lastName: true } } },
      orderBy: { createdAt: 'asc' },
    });
  }

  async grantAccess(
    actor: ActorContext, endpointId: string, userId: string,
    window: { startsAt?: string | null; expiresAt?: string | null; schedule?: unknown } = {},
  ) {
    const endpoint = await this.acl.assertEndpointInScope(actor, endpointId, CAP.USERS_MANAGE);
    this.acl.assertCapability(actor, CAP.USERS_MANAGE);

    // The grantee must belong to the same business as the computer. Without
    // this a Business Owner could hand access to someone from elsewhere.
    const membership = await this.prisma.membership.findFirst({
      where: { userId, isActive: true, customerId: endpoint.customerId ?? '__none__' },
      select: { id: true, tenantId: true },
    });
    if (!membership) throw new NotFoundException('That user is not an active member of this customer');

    const startsAt = window.startsAt ? new Date(window.startsAt) : null;
    const expiresAt = window.expiresAt ? new Date(window.expiresAt) : null;
    if ((startsAt && isNaN(startsAt.getTime())) || (expiresAt && isNaN(expiresAt.getTime()))) {
      throw new BadRequestException('Access window dates are not valid');
    }
    if (startsAt && expiresAt && expiresAt <= startsAt) throw new BadRequestException('The end must be after the start');
    let schedule: ReturnType<typeof parseSchedule>;
    try { schedule = parseSchedule(window.schedule); } catch (e) { throw new BadRequestException((e as Error).message); }
    const windowData = {
      startsAt, expiresAt, expiryAuditedAt: null,
      schedule: schedule ? (schedule as unknown as Prisma.InputJsonValue) : Prisma.JsonNull,
    };

    const prior = await this.prisma.computerAccess.findUnique({ where: { userId_endpointId: { userId, endpointId } }, select: { startsAt: true, expiresAt: true, schedule: true } });
    const row = await this.prisma.computerAccess.upsert({
      where: { userId_endpointId: { userId, endpointId } },
      update: { grantedBy: actor.userId, ...windowData },
      create: { tenantId: membership.tenantId, endpointId, userId, grantedBy: actor.userId, ...windowData },
      include: { user: { select: { id: true, email: true, firstName: true, lastName: true } } },
    });

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_ACCESS_GRANTED', resource: 'endpoint', resourceId: endpointId,
      meta: { userId, startsAt, expiresAt, schedule: describeSchedule(schedule) },
    });
    // 0.230 (§201): re-granting with a window that does not hold now (a start
    // in the future, an end in the past, a schedule outside this hour) takes
    // away access the old window gave. A later end is the expiry sweep's
    // (computer_access_expired); a new or a wider grant emits nothing.
    const now = new Date();
    if (computerAccessActive(prior, now) && !computerAccessActive(row, now)) {
      await this.revocations?.emit({ userId, customerId: endpoint.customerId ?? null, endpointIds: [endpointId], trigger: 'computer_access_narrowed', actorId: actor.userId, actorIp: actor.ip });
    }
    return row;
  }

  async revokeAccess(actor: ActorContext, endpointId: string, userId: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, endpointId, CAP.USERS_MANAGE);
    this.acl.assertCapability(actor, CAP.USERS_MANAGE);

    await this.prisma.computerAccess.deleteMany({ where: { endpointId, userId } });
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_ACCESS_REVOKED', resource: 'endpoint', resourceId: endpointId,
      meta: { userId },
    });
    // 0.207 (§201): this one device, unless they still reach it another way.
    await this.revocations?.emit({ userId, customerId: endpoint.customerId ?? null, endpointIds: [endpointId], trigger: 'computer_access_revoked', actorId: actor.userId, actorIp: actor.ip });
  }

  async setAccessMode(actor: ActorContext, endpointId: string, mode: 'ASSIGNED_USERS' | 'COMPANY_WIDE') {
    const endpoint = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_EDIT);
    // COMPANY_WIDE grants every member of the business at once, so it needs
    // the same capability as granting one of them (grantAccess).
    // 0.186 (§176, R01): computers:edit and users:manage from one grant on this computer.
    await this.acl.assertEndpointCapabilities(actor, endpointId, [CAP.COMPUTERS_EDIT, CAP.USERS_MANAGE]);

    const updated = await this.prisma.endpoint.update({
      where: { id: endpointId }, data: { accessMode: mode }, select: { id: true, accessMode: true },
    });
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_UPDATED', resource: 'endpoint', resourceId: endpointId,
      meta: { accessMode: mode },
    });
    // 0.230 (§201): company-wide → assigned users only: every Business User
    // without a grant on it lost it. The other way round widens.
    if (endpoint.accessMode === 'COMPANY_WIDE' && updated.accessMode === 'ASSIGNED_USERS' && endpoint.customerId) {
      await emitLosses(this.revocations, await usersOfCustomer(this.prisma, endpoint.customerId, [endpointId]), 'access_mode_restricted', actor);
    }
    return updated;
  }

  // ── Enrollment plumbing ───────────────────────────────────────────────────

  async setRustdeskNode(
    tenantId: string,
    endpointId: string,
    rustdeskId: string,
    meta?: { platform?: string; version?: string; hostname?: string },
  ) {
    // A rustdeskId may only ever map to one computer, platform-wide.
    const dupe = await this.prisma.rustdeskNode.findFirst({ where: { rustdeskId, endpointId: { not: endpointId } } });
    if (dupe) throw new ConflictException('That RustDesk ID is already assigned to another device');

    const existing = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { tenantId: true } });
    if (existing && existing.tenantId && existing.tenantId !== tenantId) {
      throw new ConflictException('RustDesk node is bound to a different account');
    }
    return this.prisma.rustdeskNode.upsert({
      where: { endpointId },
      create: { tenantId, endpointId, rustdeskId, ...meta },
      update: { rustdeskId, lastSeenAt: new Date(), ...meta },
    });
  }

  // The AI summary moved to integration/timeline.service.ts in 0.34: it is
  // requested through ClientSt0r's gateway, and rem0te holds no provider key.

  // ── Inventory, updates and event logs ─────────────────────────────────────

  /**
   * Everything this computer has reported about itself.
   *
   * Also returns the RustDesk-client staleness, because "what needs updating
   * on this machine" is one question to the person asking it even though the
   * two answers come from different places: Windows Update pending patches are
   * collected by the agent, and the client version is compared against the
   * release this server serves.
   */
  async getInventory(actor: ActorContext, id: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);

    const [inventory, endpointRow, node, commands] = await Promise.all([
      this.inventory.get(id),
      this.prisma.endpoint.findUnique({ where: { id }, select: { agentVersion: true, updateChannel: true, agentSha256: true, signedSeenAt: true, platform: true } }),
      this.prisma.rustdeskNode.findUnique({
        where: { endpointId: id },
        select: {
          version: true, updateTargetVersion: true, updateRequestedAt: true,
          updateRequestSource: true, updateHoldReason: true,
          agentSecretHash: true, reinstallRequestedAt: true, reinstallDispatchedAt: true, pendingPasswordAt: true,
          candidateSecretSeenAt: true, candidateSecretFirstAt: true,
          candidateSecretIp: true, candidateSecretConflict: true,
          agentSecretSetAt: true, secretRotationRequestedAt: true, pendingSecretAt: true,
          retiredSecretHash: true, retiredSecretSeenAt: true, secretRotationProtocol: true,
        },
      }),
      this.inventory.listCommands(id, 10),
    ]);
    // 0.210 (§205): on a read-only standard agent a staged RustDesk update,
    // reinstall or password rotation is never delivered. Said so, instead of
    // "applies on the next heartbeat".
    const facts = endpointRow;
    const [updateUndeliverable, reinstallUndeliverable, rotationUndeliverable] = await Promise.all(
      (['rustdesk_update', 'reinstall', 'rotation'] as const).map(async (k) => (await this.updateTrust.undeliverableTo(k))(facts)),
    );
    const pendingRotationAt = node?.pendingPasswordAt ?? null;

    return {
      // 0.210 (§205): what this computer's agent can be handed. `notDelivered`
      // names each kind of staged work that is there and never goes out.
      standardAgent: {
        readOnly: rotationUndeliverable,
        notDelivered: [
          ...(updateUndeliverable && node?.updateRequestedAt ? ['rustdesk_update'] : []),
          ...(reinstallUndeliverable && node?.reinstallRequestedAt ? ['reinstall'] : []),
          ...(rotationUndeliverable && pendingRotationAt ? ['rotation'] : []),
        ],
        text: rotationUndeliverable ? NOT_DELIVERED_STANDARD_TEXT : null,
      },
      inventory,
      rustdesk: {
        installedVersion: node?.version ?? null,
        // A staged upgrade the endpoint has not applied yet. Surfaced here so
        // the device page agrees with the Updates page instead of quietly
        // disagreeing with it.
        stagedVersion: node?.updateTargetVersion ?? null,
        stagedAt: node?.updateRequestedAt ?? null,
        // 0.32: 'policy' waits for the business's update window; 'manual' goes
        // on the next heartbeat. The page must not promise the latter for both.
        stagedSource: node?.updateRequestedAt ? (node.updateRequestSource === 'POLICY' ? 'policy' : 'manual') : null,
        stagedHoldReason: node?.updateRequestSource === 'POLICY' ? node.updateHoldReason ?? null : null,
        stagedNotDelivered: !!node?.updateRequestedAt && updateUndeliverable,
      },
      // The Rem0te agent, which is a different question from the RustDesk
      // client: it is what decides whether this machine can collect anything
      // at all.
      //
      // `outdated` is decided against AGENT_CONTRACT_VERSION, not against this
      // server's version. Those are different numbers, and comparing with the
      // platform version meant every release — a README fix included — marked
      // the whole fleet outdated next to a button offering a ~40 MB reinstall
      // per machine. `required` is surfaced so the UI can name the bar rather
      // than asking someone to compare two strings.
      agent: {
        version: endpointRow?.agentVersion ?? null,
        // 0.70.1: what to show (see common/agent-version-view.ts); `version` stays the recorded label.
        versionView: endpointRow ? this.deviceList.agentVersionOf(endpointRow) : null,
        server: this.platformVersion(),
        required: AGENT_CONTRACT_VERSION,
        outdated: !agentMeetsContract(endpointRow?.agentVersion),
        reinstallPending: !!node?.reinstallRequestedAt,
        reinstallDispatched: !!node?.reinstallDispatchedAt && !reinstallUndeliverable,
        reinstallNotDelivered: !!node?.reinstallRequestedAt && reinstallUndeliverable,
      },
      // The one thing that explains an endpoint reporting nothing at all: its
      // installer predates device secrets, so the server takes nothing it
      // says. Without this the UI can only show empty cards and no reason.
      agentBound: !!node?.agentSecretHash,
      // The machine is heartbeating with a secret the server does not hold,
      // so nothing it sends is accepted. Without this the page shows a
      // computer that simply went offline.
      secretMismatch: node?.candidateSecretSeenAt
        ? {
            firstSeenAt: node.candidateSecretFirstAt,
            lastSeenAt: node.candidateSecretSeenAt,
            fromIp: node.candidateSecretIp,
            conflict: node.candidateSecretConflict,
            acceptable: !node.candidateSecretConflict &&
              Date.now() - node.candidateSecretSeenAt.getTime() < CANDIDATE_LIVE_MS,
          }
        : null,
      // 0.201.0 (§198): device-secret rotation, as times and flags. Never a
      // secret or a digest: `rotatedAway` says one was retired, not which.
      secretRotation: node?.agentSecretHash
        ? {
            supported: (node.secretRotationProtocol ?? 0) >= 1,
            requestedAt: node.secretRotationRequestedAt,
            proposedAt: node.pendingSecretAt,
            boundAt: node.agentSecretSetAt,
            rotatedAway: !!node.retiredSecretHash,
            retiredSecretSeenAt: node.retiredSecretSeenAt,
          }
        : null,
      commands,
    };
  }

  /**
   * Refuse, before anything is staged, a request the read-only Linux (0.32)
   * or macOS (0.33) agent would ignore. It acts on nothing the server sends,
   * so a staged rotation, reinstall or event-log query would sit there
   * looking accepted.
   */
  private async refuseOnReadOnlyAgent(endpointId: string, what: string) {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true } });
    const refusal = readOnlyAgentRefusal(ep?.platform, what);
    if (refusal) throw new BadRequestException(refusal);
  }

  /**
   * 0.202 (§194): the standard (legacy) Windows agent is read-only until it
   * is migrated to the signed agent. A rotation is refused unless the
   * heartbeat gate passes (a test database only). A reinstall is also
   * allowed under portal migration, where the reinstall flag fetches the
   * migration and nothing else. The heartbeat withholds either way
   * (standardAgentHandout); this says so up front instead of staging
   * something that is never delivered.
   */
  private async refuseOnStandardAgent(endpointId: string, what: string, kind: 'rotate' | 'reinstall') {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, updateChannel: true, signedSeenAt: true } });
    if (!ep || !isWindowsPlatform(ep.platform) || runsSignedAgent({ updateChannel: ep.updateChannel, signedSeenAt: ep.signedSeenAt })) return;
    const gate = await this.updateTrust.gateForHeartbeat('legacy');
    if (standardAgentMayRunCode(gate) || (kind === 'reinstall' && gate === 'migrate')) return;
    throw new ConflictException(standardAgentRefusal(what));
  }

  /** This server's version — what a freshly generated installer reports. */
  private platformVersion(): string {
    try {
      const file = process.env.VERSION_FILE
        ?? path.join(process.env.PROJECT_ROOT ?? process.cwd(), 'version.json');
      return (JSON.parse(fs.readFileSync(file, 'utf8')) as { version?: string }).version ?? 'unknown';
    } catch {
      return 'unknown';
    }
  }

  /**
   * Ask a computer to re-collect its inventory and re-check Windows Update.
   *
   * Nothing happens immediately: the commands sit in the queue until the
   * endpoint's next heartbeat, up to three minutes away. The UI says so rather
   * than spinning as though this were synchronous.
   */
  async requestInventoryRefresh(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    await this.admitWrite(actor, id, 'EVIDENCE'); // read-only collection: device/business caps, not the write cap

    const staged = [];
    for (const type of ['INVENTORY_REFRESH', 'UPDATE_SCAN'] as const) {
      const cmd = await this.inventory.stage({
        endpointId: id,
        tenantId: endpoint.tenantId, customerId: endpoint.customerId,
        type,
        requestedById: actor.userId,
      });
      if (cmd) staged.push({ id: cmd.id, type: cmd.type });
    }
    // A signed agent also runs a full patch scan (0.27) on its next heartbeat.
    await this.prisma.endpoint.updateMany({ where: { id, updateChannel: 'signed' }, data: { patchScanRequestedAt: new Date() } });

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_INVENTORY_REFRESH_REQUESTED',
      resource: 'endpoint', resourceId: id,
    });

    return { staged };
  }

  /**
   * Ask a computer for a slice of one of its Windows event logs.
   *
   * Audited unconditionally, and with the query in the metadata. Someone
   * reading a customer's Security log is a thing that has to be answerable
   * after the fact — which log, how far back, and who asked.
   */
  async requestEventLog(actor: ActorContext, id: string, params: Record<string, unknown>) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EVENT_LOGS);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    await this.admitWrite(actor, id, 'EVIDENCE'); // read-only collection: device/business caps, not the write cap

    // Throws on an unknown log name or an out-of-range bound before anything
    // is written, so a rejected request leaves no row behind.
    const validated = this.inventory.validateParams('EVENT_LOG_QUERY', params);
    await this.refuseOnReadOnlyAgent(id, 'Reading an event log');

    const cmd = await this.inventory.stage({
      endpointId: id,
      tenantId: endpoint.tenantId, customerId: endpoint.customerId,
      type: 'EVENT_LOG_QUERY',
      params,
      requestedById: actor.userId,
    });

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_EVENT_LOG_REQUESTED',
      resource: 'endpoint', resourceId: id,
      meta: { ...validated, commandId: cmd?.id },
    });

    if (!cmd) throw new InternalServerErrorException('Could not queue the request');
    return { commandId: cmd.id, status: cmd.status };
  }

  /**
   * Ask a computer to re-run its installer.
   *
   * This is the only way to upgrade the *agent* on a machine whose RustDesk
   * client is already current: `requestRustdeskUpdate` compares versions and
   * skips anything on the latest client, which is right for its purpose and
   * leaves the agent stuck at whatever the last install left behind.
   *
   * Re-running is idempotent and non-destructive — the installer keeps the
   * machine's server configuration, its permanent password and its enrolment,
   * and replaces the heartbeat script. It does pull the client binary again,
   * so it is not free; the endpoint's own 30-minute floor stops a stuck
   * request turning into a download loop.
   *
   * COMPUTERS_EDIT, not COMPUTERS_VIEW: unlike an inventory refresh this
   * installs software on somebody's machine.
   */
  async requestAgentReinstall(actor: ActorContext, id: string) {
    const endpoint = await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    await this.admitWrite(actor, id);
    await this.refuseOnReadOnlyAgent(id, 'Reinstalling the agent from the console');
    await this.refuseOnStandardAgent(id, 'Reinstalling the agent from the console', 'reinstall');

    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: id },
      select: { id: true, agentSecretHash: true, reinstallRequestedAt: true },
    });
    if (!node) throw new NotFoundException('No RustDesk node linked to this device');

    // The heartbeat only hands work to an endpoint that authenticated with its
    // device secret, so staging this for an unbound machine would look like it
    // worked and do nothing at all — which is precisely the trap the RustDesk
    // staging fell into, leaving one endpoint advertising a pending upgrade for
    // three weeks. Refuse instead, and say what the operator has to do.
    if (!node.agentSecretHash) {
      throw new BadRequestException(
        'This computer has never authenticated with a device secret, so the server cannot ' +
        'ask it to do anything. Re-run the installer on the machine itself once; after that ' +
        'it can be reinstalled from here.',
      );
    }

    await this.prisma.rustdeskNode.update({
      where: { id: node.id },
      data: {
        reinstallRequestedAt: new Date(),
        reinstallRequestedBy: actor.userId ?? null,
        // Cleared so a repeat request is dispatched again rather than being
        // treated as one already satisfied.
        reinstallDispatchedAt: null,
      },
    });

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_AGENT_REINSTALL_REQUESTED', resource: 'endpoint', resourceId: id,
      meta: { requeued: !!node.reinstallRequestedAt },
    });

    return { status: 'PENDING' };
  }

  /**
   * The last event-log query run against this computer, whoever ran it.
   *
   * Same capability as making the request: this returns log contents, so
   * gating it on `computers:view` would mean the capability only controlled
   * who could ask, not who could read the answer.
   */
  async latestEventLog(actor: ActorContext, id: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EVENT_LOGS);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    return this.inventory.latestEventLog(id);
  }

  /**
   * Poll one command.
   *
   * An EVENT_LOG_QUERY result contains log contents, so this is gated on the
   * same capability that could ask for it — not on `computers:view`. Otherwise
   * the capability would only control who can make the request, and anyone who
   * could see the computer could read the answer.
   */
  async getCommand(actor: ActorContext, id: string, commandId: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);

    const cmd = await this.inventory.getCommand(id, commandId);
    if (!cmd) throw new NotFoundException('Request not found');
    if (cmd.type === 'EVENT_LOG_QUERY') {
      await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_EVENT_LOGS);
      this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    }
    return cmd;
  }

}
