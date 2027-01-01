import { ActionsService, type RemovalReport } from '../actions/actions.service';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { AVAILABILITY_MIN_GAP_MS, DAY_MINUTES } from '../reports/period-history';
import { utcDay } from '../security-center/scores';
import { diffInventory } from '../monitoring/engine';
import { recordChanges } from '../endpoint-inventory/change-history';
import { MsaService } from '../msa/msa.service';
import { carriesLiveSample, DUAL_AUDIT_EVERY_MS, heartbeatKind, heartbeatMayAct, isInstallerCheckIn, type HeartbeatKind } from '../common/agent-identity';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { AgentMigrationService } from '../update-trust/agent-migration.service';
import {
  Injectable,
  NotFoundException,
  BadRequestException,
  ForbiddenException,
  Logger, UnauthorizedException, HttpException, HttpStatus, ServiceUnavailableException } from '@nestjs/common';
import { randomBytes, createCipheriv, createDecipheriv, createHash, timingSafeEqual } from 'crypto';
import { runFixed, SQLITE3_PATH } from '../common/fixed-exec';
import { readFileSync } from 'fs';
import * as path from 'path';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { ConfigService } from '@nestjs/config';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { CreateClaimTokenDto, ClaimEndpointDto } from './dto/enrollment.dto';
import { deviceKeyOf, deviceLabel, deviceMeta, deviceWhere, nodeNames, type DeviceKey } from '../common/management-id';
import { isLinuxPlatform, isMacPlatform } from '../common/platform';
import { reportedLinuxActions } from '../actions/linux-worker';
import { SessionEventsService } from '../sessions/session-events.service';
import { UpdateRolloutService } from '../admin/update-rollout.service';
import { EventCollectionService } from '../event-log-collection/event-collection.service';
import { MonitoringService } from '../monitoring/monitoring.service';
import { DiagnosticsCatalogService } from '../diagnostics-catalog/diagnostics-catalog.service';
import { ContainmentService } from '../containment/containment.service';
import { ClientUpdatesService } from '../client-updates/client-updates.service';
import { EndpointInventoryService } from '../endpoint-inventory/endpoint-inventory.service';
import { CANDIDATE_LIVE_MS, CANDIDATE_SETTLE_MS } from './device-secret';
import { rotationSignal } from './secret-rotation';
import { retireRemovedSecret } from './removal-retire';
import { enrolmentAfterBind, enrolmentAfterRotation, linuxHeartbeatIdentity, rotationCarriesIdentity, rotationHeldByPlans } from './enrolment-identity';
import { deviceText, withDeviceText } from './device-text';
import { queryHbbsOnline } from './hbbs-presence';
import { RemoteHealthService } from '../remote-health/remote-health.service';
import { HbbsPeerSnapshot, PEER_SNAPSHOT_SQL, parsePeerIds } from './hbbs-peer-snapshot';
import { compareVersions } from '../common/agent-contract';
import { assertFresh } from '../security-controls/review';
import { MetricsService } from '../metrics/metrics.service';
import { ChatService } from '../chat/chat.service';
import { AgentAutoUpdateService } from '../agent-auto-update/agent-auto-update.service';
import { keyState } from '../adoption/deployment-key';
import { isUnassigned } from '../common/unassigned';
import { RejectionGate } from '../common/rejection-audit';
import { POOL_MAX_PENDING, POOL_MAX_PENDING_PER_SOURCE, poolRefusal } from '../common/pool-limits';
import { remoteWorkWanted } from '../remote-ops/presence';
import { standardAgentHandout, standardAgentMayRunCode, standardWorkUndeliverable, type HeartbeatGate } from '../update-trust/standard-agent';


/**
 * How a token mint proved more than a session (0.33): a fresh step-up for a
 * person, or the API key itself. Every caller of createClaimToken has to say
 * which, so a new route cannot mint on a bare session by forgetting.
 *
 * 0.161 (§152): the api-key arm carries nothing. The key is the actor's own
 * machine principal, set by ApiKeyAuthGuard, and it must hold
 * `enrollment:write`. A key never passes a fresh-authentication check: it is
 * authorised by its scope, which was granted when a person created the key
 * (under `apikey.create`), and assertFresh refuses a key outright.
 */
export type TokenMintAuth =
  | { via: 'session'; freshMethod: string | null }
  | { via: 'api-key' };

@Injectable()
export class EnrollmentService {
  private readonly logger = new Logger(EnrollmentService.name);
  /** 0.185 (§175): refused authentications are recorded at most once a minute per computer and reason. */
  private readonly rejections = new RejectionGate();
  private readonly tokenTtlHours = 24;
  private readonly encKey: Buffer;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly config: ConfigService,
    private readonly acl: AccessControlService,
    private readonly inventory: EndpointInventoryService,
    private readonly sessionEvents: SessionEventsService,
    private readonly rollouts: UpdateRolloutService,
    private readonly updateTrust: UpdateTrustService,
    private readonly actions: ActionsService,
    private readonly containment: ContainmentService,
    private readonly monitoring: MonitoringService,
    private readonly diagnostics: DiagnosticsCatalogService,
    private readonly clientUpdates: ClientUpdatesService,
    private readonly metrics: MetricsService,
    private readonly agentMigration: AgentMigrationService,
    private readonly chat: ChatService,
    private readonly agentAuto: AgentAutoUpdateService,
    private readonly msa: MsaService,
    private readonly remoteHealth: RemoteHealthService,
    private readonly eventCollection: EventCollectionService,
  ) {
    const rawKey = this.config.get<string>('ENCRYPTION_KEY');
    if (!rawKey || !/^[0-9a-fA-F]{64}$/.test(rawKey) || rawKey.toLowerCase() === '0'.repeat(64)) {
      throw new Error('ENCRYPTION_KEY is missing or invalid — refusing to start. Set a 64-hex-char key.');
    }
    this.encKey = Buffer.from(rawKey, 'hex');
  }

  private encryptPassword(text: string): string {
    // 12 bytes is the GCM standard nonce length. The IV is stored with each
    // record, so anything written when this was 16 still decrypts.
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encKey, iv);
    const enc = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
  }

  /**
   * Mint a managed-device enrollment token.
   *
   * The business the device will land in is decided here, from the caller's
   * scope — never by the machine that later redeems the token. Everything the
   * token carries (business, access mode, assigned users) is validated now,
   * so a device can only ever enroll itself where an authorised person said
   * it could.
   *
   * Minting needs proof beyond the session (0.33). An enrolment token puts a
   * machine of the holder's choosing into a business, where it is handed that
   * business's monitoring, update policies and relay configuration — so a
   * stolen or unattended session must not be enough. A signed-in person needs
   * a fresh re-authentication (step-up, ten minutes, this sign-in only),
   * whatever their role and whatever step-up actions are configured. An API
   * key cannot step up; it keeps the ability because the key is itself the
   * second proof — a separate secret, bound to one business, carrying the
   * explicit `enrollment:write` scope, and creating any key needs the same
   * fresh re-authentication (ApiKeysService.create). The check runs after
   * every scope and input check, so someone with no business here is refused
   * outright rather than asked to re-authenticate first.
   */
  async createClaimToken(actor: ActorContext, dto: CreateClaimTokenDto & { businessId?: string }, auth: TokenMintAuth) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_ADD);

    const businessId = this.acl.requireScope(actor, dto.businessId ?? dto.customerId);
    const business = await this.prisma.customer.findFirst({
      where: { id: businessId, isArchived: false },
      select: { id: true, tenantId: true, name: true },
    });
    if (!business) throw new NotFoundException('Business not found');

    if (dto.endpointId) {
      // Re-enrolling an existing computer: it must already be in this business.
      // 0.186 (§176, R01): computers:add (the route's) from the grant on this computer.
      await this.acl.assertEndpointInScope(actor, dto.endpointId, CAP.COMPUTERS_ADD);
    }

    // Every assigned user must belong to the SAME business as the device.
    // Without this check a token could hand a stranger standing access to a
    // machine the moment it enrolls.
    let assignedUserIds: string[] = [];
    if (dto.assignedUserIds && dto.assignedUserIds.length > 0) {
      const memberships = await this.prisma.membership.findMany({
        where: { customerId: businessId, isActive: true, userId: { in: dto.assignedUserIds } },
        select: { userId: true },
      });
      const validIds = new Set(memberships.map((m) => m.userId));
      const missing = dto.assignedUserIds.filter((id) => !validIds.has(id));
      if (missing.length > 0) {
        throw new BadRequestException(
          `These users are not active members of ${business.name}: ${missing.join(', ')}`,
        );
      }
      assignedUserIds = dto.assignedUserIds;
    }

    if (dto.endpointGroupId) {
      // The business's own group, or a pre-0.33 one with no business in the
      // same tenant (0.33: a group holds only its own business's computers).
      const group = await this.prisma.endpointGroup.findFirst({
        where: { id: dto.endpointGroupId, OR: [{ customerId: businessId }, { customerId: null, tenantId: business.tenantId }] },
        select: { id: true, kind: true },
      });
      if (!group) throw new BadRequestException('Unknown computer group');
      // 0.34: a claim adds a membership row, which a rule group never has.
      if (group.kind === 'RULE') throw new BadRequestException({ code: 'RULE_GROUP', message: 'That is a rule group: a new computer is in it when it matches the rule. Pick a static group, or none.' });
    }

    // The site, like the business, is fixed now. It must be an active site of
    // THIS business: a site id from another business is refused with the same
    // message as one that does not exist, so it cannot be used to probe.
    let site: { id: string; name: string } | null = null;
    if (dto.siteId) {
      site = await this.prisma.site.findFirst({
        where: { id: dto.siteId, customerId: businessId, isActive: true },
        select: { id: true, name: true },
      });
      if (!site) throw new BadRequestException('Unknown site for this customer');
    }

    if (auth.via === 'session') {
      assertFresh(auth.freshMethod, {
        action: 'enrollment.create',
        message: 'Confirm it is you to make an install link: an enrolment token adds a computer to this business.',
      });
    } else if (!actor.machine || !actor.machine.scopes.includes('enrollment:write')) {
      throw new ForbiddenException('Only an API key with the enrollment:write scope can mint a token without a fresh sign-in');
    }

    const token = randomBytes(32).toString('hex');
    const tokenHash = createHash('sha256').update(token).digest('hex');
    const expiresAt = new Date(Date.now() + this.tokenTtlHours * 60 * 60 * 1000);

    const record = await this.prisma.deviceClaimToken.create({
      data: {
        tenantId: business.tenantId,
        token: tokenHash,
        expiresAt,
        endpointId: dto.endpointId ?? null,
        customerName: business.name,
        siteName: site?.name ?? dto.siteName ?? null,
        siteId: site?.id ?? null,
        description: dto.description ?? null,
        customerId: businessId,
        accessMode: dto.accessMode ?? 'ASSIGNED_USERS',
        assignedUserIds,
        endpointGroupId: dto.endpointGroupId ?? null,
        // A key's token is recorded against the person who created the key
        // (a user id); the key itself is on the audit row (§152).
        createdById: actor.machine?.createdById ?? actor.userId,
      },
    });

    // 0.164: the token is a credential, so its record is written before it is
    // handed back, and a failed record withholds it (logOrFail). The row is
    // removed too, so nothing that never reached anyone stays redeemable.
    await this.audit.logOrFail({
      tenantId: business.tenantId,
      customerId: businessId,
      actorId: actor.userId,
      actorIp: actor.ip,
      action: 'CLAIM_TOKEN_CREATED',
      resource: 'device_claim_token',
      resourceId: record.id,
      meta: {
        endpointId: dto.endpointId,
        description: dto.description,
        businessId,
        ...(site ? { siteId: site.id } : {}),
        accessMode: dto.accessMode ?? 'ASSIGNED_USERS',
        assignedUserIds,
        // What proved this was not just a session (0.33).
        ...(auth.via === 'session' ? { mintedVia: 'session', stepUpMethod: auth.freshMethod } : { mintedVia: 'api-key', apiKeyId: actor.machine?.keyId }),
      },
    }).catch(async (e) => {
      await this.prisma.deviceClaimToken.deleteMany({ where: { id: record.id } }).catch(() => undefined);
      throw e;
    });

    // The raw token is returned once so the caller can build the install URL;
    // only its hash is stored.
    return { ...record, token };
  }

  async listClaimTokens(actor: ActorContext, businessId?: string) {
    // 0.161 (§152): a key lists the tokens its enrollment:write scope mints.
    this.acl.assertCapability(actor, actor.machine ? CAP.COMPUTERS_ADD : CAP.COMPUTERS_VIEW);
    const scope = this.acl.resolveScope(actor, businessId);

    const rows = await this.prisma.deviceClaimToken.findMany({
      where: { ...(scope ? { customerId: scope } : {}) },
      include: {
        endpoint: { select: { id: true, name: true, hostname: true } },
        // Enough to show which business a token is bound to, nothing more.
        tenant: { select: { id: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
    // 0.121: `token` holds the SHA-256 of the one-time token (the raw value is
    // returned once, at minting). A hash cannot enrol anything, but it is
    // nobody's business either: the console and the public API list every
    // field but it.
    return rows.map(({ token: _hash, ...row }) => row);
  }

  /**
   * Has the device this token was made for appeared yet, and how is it? (Add
   * device, step 4 and 5.)
   *
   * The token is looked up inside the caller's business, exactly as the token
   * list is; a token of another business is a 404, never a 403. The device is
   * then read through `endpointVisibilityWhere`, AND-ed with its id: a person
   * who may mint tokens is not thereby entitled to see every computer one
   * enrols (a Business User minting an ASSIGNED_USERS token for somebody
   * else), so such a device is reported as enrolled but not shown.
   *
   * Nothing secret leaves here: no token, no token hash, no device secret —
   * only whether a secret is bound, and when.
   */
  async claimTokenStatus(actor: ActorContext, tokenId: string) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const scope = this.acl.resolveScope(actor);
    const record = await this.prisma.deviceClaimToken.findFirst({
      where: { id: tokenId, ...(scope ? { customerId: scope } : {}) },
      select: {
        id: true, customerId: true, customerName: true, siteId: true, siteName: true, endpointId: true,
        accessMode: true, description: true, createdAt: true, expiresAt: true, claimedAt: true,
      },
    });
    if (!record) throw new NotFoundException('Token not found');

    const now = new Date();
    let state: 'waiting' | 'expired' | 'claiming' | 'enrolled';
    if (!record.claimedAt) state = record.expiresAt < now ? 'expired' : 'waiting';
    // Consumed, but the claim has not yet recorded what it enrolled (a fresh
    // token's endpointId is written last). Either it finishes in a moment or
    // it fails and hands the token back.
    else state = record.endpointId ? 'enrolled' : 'claiming';

    let device: Record<string, unknown> | null = null;
    let deviceVisible = false;
    if (state === 'enrolled' && record.endpointId) {
      const ep = await this.prisma.endpoint.findFirst({
        where: { AND: [this.acl.endpointVisibilityWhere(actor, record.customerId), { id: record.endpointId }] },
        select: {
          id: true, name: true, hostname: true, platform: true, osVersion: true, status: true,
          isOnline: true, lastSeenAt: true, createdAt: true, agentVersion: true, updateChannel: true, agentSha256: true, signedSeenAt: true,
          customerId: true, customer: { select: { id: true, name: true } },
          site: { select: { id: true, name: true } },
          rustdeskNode: { select: { agentSecretHash: true, agentSecretSetAt: true, lastSeenAt: true } },
          inventory: { select: { collectedAt: true, liveSampledAt: true, osCaption: true, updatesCheckedAt: true } },
        },
      });
      // The automatic inventory pass (0.68), so the page can say where it is
      // rather than "not received yet" whatever happened: not asked yet,
      // asked, or failed with the agent's own reason.
      const ask = ep && !ep.inventory?.collectedAt
        ? await this.prisma.endpointCommand.findFirst({
          where: { endpointId: ep.id, type: 'INVENTORY_REFRESH', requestedById: null },
          orderBy: { createdAt: 'desc' },
          select: { status: true, error: true, dispatchedAt: true, completedAt: true },
        })
        : null;
      if (ep) {
        deviceVisible = true;
        const { rustdeskNode: node, inventory: inv, agentSha256: _sha, signedSeenAt: _seen, ...rest } = ep;
        device = {
          ...rest,
          // 0.70.1: what the page shows; agentVersion stays the recorded label.
          agentVersionView: this.updateTrust.agentVersionOf(ep),
          // Same three-way classification as the device list.
          agentType: ep.updateChannel === 'signed' ? 'signed' : ep.agentVersion ? 'standard' : 'none',
          agentBound: !!node?.agentSecretHash,
          agentBoundAt: node?.agentSecretSetAt ?? null,
          inventoryCollectedAt: inv?.collectedAt ?? null,
          liveSampledAt: inv?.liveSampledAt ?? null,
          updatesCheckedAt: inv?.updatesCheckedAt ?? null,
          osCaption: inv?.osCaption ?? null,
          inventoryAsk: ask ? { status: ask.status, error: ask.error, dispatchedAt: ask.dispatchedAt, completedAt: ask.completedAt } : null,
        };
      }
    }

    return {
      token: {
        id: record.id, businessId: record.customerId, businessName: record.customerName,
        siteId: record.siteId, siteName: record.siteName, accessMode: record.accessMode,
        description: record.description, createdAt: record.createdAt, expiresAt: record.expiresAt,
        claimedAt: record.claimedAt,
      },
      state,
      deviceVisible,
      device,
    };
  }

  async claimEndpoint(dto: ClaimEndpointDto, claimedByIp?: string) {
    const tokenHash = createHash('sha256').update(dto.token).digest('hex');
    const record = await this.prisma.deviceClaimToken.findUnique({
      where: { token: tokenHash },
    });

    if (!record) {
      // 0.57: a multi-use deployment key rides the same field (every
      // installer already sends `token`). Looked up only when the value is
      // not a claim token, so single-use claims are unchanged.
      const key = await this.prisma.deploymentKey.findUnique({ where: { keyHash: tokenHash } });
      if (key) return this.enrolWithDeploymentKey(withDeviceText(dto), key, claimedByIp);
      throw new NotFoundException('Claim token not found');
    }
    if (record.claimedAt) throw new BadRequestException('Token has already been used');
    if (record.expiresAt < new Date()) throw new BadRequestException('Token has expired');

    // Consume the token before doing anything with it. The checks above read
    // and the write used to come at the very end, so two installers racing
    // the same token both passed and both enrolled. A conditional update is
    // the single-use guarantee; the reads above only pick the error message.
    const consumed = await this.prisma.deviceClaimToken.updateMany({
      where: { id: record.id, claimedAt: null, expiresAt: { gte: new Date() } },
      data: { claimedAt: new Date(), claimedByIp: claimedByIp ?? null },
    });
    if (consumed.count !== 1) throw new BadRequestException('Token has already been used');

    try {
      return await this.claimWithConsumedToken(withDeviceText(dto), record, claimedByIp);
    } catch (e) {
      // A claim that failed half-way has enrolled nothing. Hand the token back
      // so the operator is not forced to mint another for a typo-class error.
      await this.prisma.deviceClaimToken.update({
        where: { id: record.id },
        data: { claimedAt: null, claimedByIp: null },
      }).catch(() => { /* the original error is the one worth reporting */ });
      throw e;
    }
  }

  private async claimWithConsumedToken(
    dto: ClaimEndpointDto,
    record: NonNullable<Awaited<ReturnType<PrismaService['deviceClaimToken']['findUnique']>>>,
    claimedByIp: string | undefined,
  ) {
    // 0.256 (§258): the computer is named by its RustDesk ID or, enrolled
    // headless, by its management ID — exactly one. Every refusal below holds
    // for either name.
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A claim names the computer by its RustDesk ID or its management ID, exactly one');
    // Check for a duplicate name globally
    const existingNode = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
    });

    // Re-enrolling the very computer this token was minted for. An operator in
    // its business chose this machine, so the claim may rebind its device
    // secret — the recovery path for a node that has none, now that a
    // heartbeat no longer binds one on first sight. Falls through to the
    // update path below, which upserts the node by endpoint.
    const reEnrolling = !!existingNode && !!record.endpointId && existingNode.endpointId === record.endpointId;
    let adoptedEndpointId: string | null = null;

    if (existingNode && !reEnrolling) {
      // One message for every refusal: the installer only needs to know it
      // was refused, and distinguishing "another account" from "this one"
      // told a token holder which RustDesk IDs exist on the platform.
      if (existingNode.tenantId) {
        throw new BadRequestException(`${deviceLabel(key)} cannot be enrolled with this token`);
      }
      // An unassigned node is a machine that heartbeated in on its own and
      // bound a device secret doing so. Adopting or replacing it means
      // proving that secret — otherwise anyone holding any business's token
      // could pull another machine out of the pending pool by its ID.
      // 0.303 (§236): one whose secret a removal retired is not free for the taking either.
      if (
        (existingNode.agentSecretHash || existingNode.retiredSecretHash) &&
        (!dto.agentSecret || !existingNode.agentSecretHash || !this.secretMatches(existingNode.agentSecretHash, dto.agentSecret))
      ) {
        throw new BadRequestException(`${deviceLabel(key)} cannot be enrolled with this token`);
      }
      if (!record.endpointId) {
        // Adopt the unassigned node/endpoint into the token's business. It
        // takes the same path as a re-enrolment below, so the token's
        // business, group, access mode, assigned users, password and hostname
        // all apply — returning early here used to leave the adopted computer
        // with only a tenant, outside the business the token was minted for.
        adoptedEndpointId = existingNode.endpointId;
      } else {
        // Token has endpointId — delete the unassigned duplicate and proceed with normal token flow
        await this.prisma.rustdeskNode.delete({ where: { id: existingNode.id } });
        await this.prisma.endpoint.delete({ where: { id: existingNode.endpointId } });
      }
    }

    // The token's site, re-checked now: it was validated at mint time, but a
    // site can be deactivated in the 24 hours a token lives. A site that no
    // longer qualifies is dropped rather than failing the install — the device
    // still lands in the right business, just without a site.
    const siteId = record.siteId && record.customerId
      ? (await this.prisma.site.findFirst({
          where: { id: record.siteId, customerId: record.customerId, isActive: true },
          select: { id: true },
        }))?.id ?? null
      : null;
    // The token's device group, the same way (0.33): it must still exist and
    // still be this business's (or a pre-0.33 group of the tenant). A group
    // deleted since the token was made is dropped, not an install failure.
    // Since 0.34 it is a membership the claim ADDS: a re-enrolled computer
    // keeps its other groups in the same business.
    const groupId = record.endpointGroupId
      ? (await this.prisma.endpointGroup.findFirst({
          // kind STATIC: a token can never name a rule group (refused when it
          // was made, and a group's kind never changes), but the claim must
          // not depend on that — the 0053 trigger would fail the install.
          where: { id: record.endpointGroupId, kind: 'STATIC', OR: [{ customerId: record.customerId ?? '__none__' }, { customerId: null, tenantId: record.tenantId }] },
          select: { id: true },
        }))?.id ?? null
      : null;

    const boundEndpointId = record.endpointId ?? adoptedEndpointId;
    let endpoint = boundEndpointId
      ? await this.prisma.endpoint.findUnique({ where: { id: boundEndpointId } })
      : null;
    // 0.283 (§290, dm.reenrol-lineage): a token minted for THIS computer
    // (record.endpointId) re-enrols it: the same id, whatever device secret,
    // RustDesk ID or management ID the installer brings. Recorded below in its
    // change history. Adopting a pooled computer is not a re-enrolment.
    const reenrolled = !!endpoint && !!record.endpointId && !adoptedEndpointId;
    const before = reenrolled
      ? await this.prisma.rustdeskNode.findUnique({ where: { endpointId: endpoint!.id }, select: { agentSecretHash: true, rustdeskId: true, managementId: true } })
      : null;
    const hostnameBefore = endpoint?.hostname ?? null;

    if (endpoint) {
      // Update existing endpoint. Token's binding overrides prior customer/access
      // if this is a re-enrollment against a specific token.
      endpoint = await this.prisma.endpoint.update({
        where: { id: endpoint.id },
        data: {
          hostname: dto.hostname ?? endpoint.hostname,
          platform: dto.platform ?? endpoint.platform,
          osVersion: dto.osVersion ?? endpoint.osVersion,
          lastSeenAt: new Date(),
          isOnline: true,
          status: 'ACTIVE',
          tenantId: record.tenantId,
          // A pooled computer was named by its own heartbeat; name it as a fresh enrolment would.
          ...(adoptedEndpointId && dto.hostname ? { name: dto.hostname } : {}),
          ...(record.customerId ? { customerId: record.customerId } : {}),
          ...(siteId ? { siteId } : {}),
          // A computer that changes business leaves its old business's
          // groups: the endpoint_leaves_foreign_groups trigger (0049) does
          // that in this statement; the token's group is added below.
          accessMode: record.accessMode,
        },
      });
      // After the update, so the trigger has already cleared any group of a
      // business the computer just left; the insert trigger refuses a group
      // of any other business.
      if (groupId) {
        await this.prisma.endpointGroupMember.createMany({ data: [{ endpointGroupId: groupId, endpointId: endpoint.id }], skipDuplicates: true });
      }
    } else {
      // Create new endpoint from token+claim context. customerId and the
      // group come from the token so the endpoint cannot enroll itself into
      // a different business.
      endpoint = await this.prisma.endpoint.create({
        data: {
          tenantId: record.tenantId,
          customerId: record.customerId ?? null,
          siteId,
          ...(groupId ? { groupMemberships: { create: { endpointGroupId: groupId } } } : {}),
          accessMode: record.accessMode,
          name: dto.hostname ?? key.rustdeskId ?? key.managementId!,
          hostname: dto.hostname ?? null,
          platform: dto.platform ?? null,
          osVersion: dto.osVersion ?? null,
          isManaged: true,
          lastSeenAt: new Date(),
          isOnline: true,
          status: 'ACTIVE',
        },
      });
    }

    // A headless computer has no RustDesk, so no RustDesk password to keep.
    const encryptedPassword = dto.password && key.rustdeskId !== undefined ? this.encryptPassword(dto.password) : undefined;

    // Upsert RustdeskNode — the join between endpoint and RustDesk ID.
    //
    // Claim is the authenticated enrollment path: redeeming a single-use claim
    // token proves the installer was handed out by an operator, so this is the
    // right moment to bind (or rebind) the device secret every later heartbeat
    // is checked against. Re-running the installer therefore re-establishes a
    // machine's identity, which is exactly the recovery path for one enrolled
    // before secrets existed.
    // 0.215 (§210): the same secret again is the same enrolment and keeps its
    // identity; any other secret is a new enrolment and clears it.
    const priorBinding = dto.agentSecret
      ? await this.prisma.rustdeskNode.findUnique({ where: { endpointId: endpoint.id }, select: { agentSecretHash: true, enrolmentSecretSha256: true } })
      : null;
    const secretBinding = dto.agentSecret
      // 0.201.0 (§198): a proposal made under the secret this replaces is moot.
      ? {
        agentSecretHash: this.hashSecret(dto.agentSecret), agentSecretSetAt: new Date(), pendingSecretHash: null, pendingSecretAt: null,
        enrolmentSecretSha256: enrolmentAfterBind(priorBinding, this.hashSecret(dto.agentSecret)),
      }
      : {};
    await this.prisma.rustdeskNode.upsert({
      where: { endpointId: endpoint.id },
      create: {
        tenantId: record.tenantId,
        endpointId: endpoint.id,
        // 0.256: the one name the claim carried; the other stays empty.
        ...nodeNames(key),
        hostname: dto.hostname ?? null,
        platform: dto.platform ?? null,
        lastSeenAt: new Date(),
        ...secretBinding,
        ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
      },
      update: {
        tenantId: record.tenantId,
        // 0.256: a re-enrolment names the computer by what it was enrolled
        // with now: a headless install clears a RustDesk ID it no longer
        // reports, and a RustDesk install clears a management ID.
        ...nodeNames(key),
        hostname: dto.hostname ?? undefined,
        platform: dto.platform ?? undefined,
        lastSeenAt: new Date(),
        ...secretBinding,
        ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
        // 0.50.2: a claim is the installer having just run on this computer,
        // so a reinstall queued for it is done. Left set, it was handed to the
        // fresh agent on its first heartbeats and the installer ran again
        // (DEWEY-WKS2022: queued 21:49, reinstalled by link 23:17, handed out
        // again at 23:17:21). Clearing a request only narrows what happens.
        reinstallRequestedAt: null, reinstallRequestedBy: null, reinstallDispatchedAt: null,
      },
    });

    // 0.283 (§290, dm.reenrol-lineage): "agent reenrolled" in the computer's
    // change history (EndpointChange, category agent), on the same id. Whether
    // the device secret was rebound and whether the computer now goes by
    // another name are said in words; no secret, hash or ID is written.
    if (reenrolled) {
      const secretRebound = !!dto.agentSecret && !(before?.agentSecretHash && this.secretMatches(before.agentSecretHash, dto.agentSecret));
      const renamed = (key.rustdeskId ?? null) !== (before?.rustdeskId ?? null) || (key.managementId ?? null) !== (before?.managementId ?? null);
      const subject = [secretRebound ? 'with a new device secret' : 'with the same device secret', ...(renamed ? ['under a new device name'] : [])].join(', ');
      await this.prisma.endpointChange.create({ data: {
        endpointId: endpoint.id, customerId: endpoint.customerId ?? null, category: 'agent', change: 'reenrolled', subject,
        before: hostnameBefore?.slice(0, 200) ?? null, after: (dto.hostname ?? hostnameBefore)?.slice(0, 200) ?? null,
      } });
    }

    // Apply user access assignments from the token. The endpoint has no say
    // in this — the assignedUserIds were locked in when the admin minted the
    // token, and were validated at that time to belong to the same tenant.
    if (record.assignedUserIds.length > 0) {
      // Upsert-then-prune so re-enrollment against a new token becomes the new
      // authoritative access list (without churning identical rows).
      const currentAccess = await this.prisma.computerAccess.findMany({
        where: { endpointId: endpoint.id },
        select: { userId: true },
      });
      const currentIds = new Set(currentAccess.map((c) => c.userId));
      const wantIds = new Set(record.assignedUserIds);

      const toAdd = record.assignedUserIds.filter((u) => !currentIds.has(u));
      const toRemove = [...currentIds].filter((u) => !wantIds.has(u));

      if (toAdd.length > 0) {
        await this.prisma.computerAccess.createMany({
          data: toAdd.map((userId) => ({
            tenantId: record.tenantId,
            endpointId: endpoint!.id,
            userId,
            grantedBy: record.createdById ?? null,
          })),
          skipDuplicates: true,
        });
      }
      if (toRemove.length > 0) {
        await this.prisma.computerAccess.deleteMany({
          where: { endpointId: endpoint.id, userId: { in: toRemove } },
        });
      }
    }

    // The token was consumed up front; record what it enrolled.
    await this.prisma.deviceClaimToken.update({
      where: { id: record.id },
      data: { endpointId: endpoint.id },
    });

    await this.audit.log({
      tenantId: record.tenantId,
      action: 'ENDPOINT_CLAIMED',
      resource: 'endpoint',
      resourceId: endpoint.id,
      actorIp: claimedByIp,
      meta: {
        ...deviceMeta(key),
        hostname: dto.hostname,
        customerId: record.customerId,
        accessMode: record.accessMode,
        assignedUsers: record.assignedUserIds.length,
        ...(siteId ? { siteId } : {}),
        ...(groupId ? { groupId } : {}),
        ...(adoptedEndpointId ? { adoptedFromPool: true } : {}),
        ...(reenrolled ? { reenrolled: true } : {}),
      },
    });

    return { endpoint, tenantId: record.tenantId };
  }

  /**
   * Enrol with a multi-use deployment key (0.57, check-security-invariants
   * §70). The business, site, group and access mode come from the key, never
   * from the computer — exactly as with a claim token.
   *
   *   review (the default): the computer lands in the unassigned pool, tagged
   *     with the key, for a Platform Admin to adopt. It is handed no work.
   *   active: it lands ACTIVE in the key's business.
   *
   * A use is consumed by one conditional UPDATE (not revoked, not expired,
   * uses left) before anything is written, and handed back if the rest fails.
   * Anything that already exists must prove its device secret. A computer
   * already in the key's business, or already pooled under this key, is a
   * no-op that consumes nothing: a GPO startup script re-runs on every boot.
   * A computer in any other business is refused with one message.
   */
  private async enrolWithDeploymentKey(
    dto: ClaimEndpointDto,
    key: NonNullable<Awaited<ReturnType<PrismaService['deploymentKey']['findUnique']>>>,
    ip: string | undefined,
  ) {
    // 0.256 (§258): the computer's one name (RustDesk ID or management ID).
    const dk = deviceKeyOf(dto);
    if (!dk) throw new BadRequestException('An enrolment names the computer by its RustDesk ID or its management ID, exactly one');
    const refused = () => new BadRequestException(`${deviceLabel(dk)} cannot be enrolled with this key`);
    const state = keyState(key);
    if (state === 'revoked') throw new BadRequestException('Deployment key has been revoked');
    if (state === 'expired') throw new BadRequestException('Deployment key has expired');
    if (state === 'exhausted') throw new BadRequestException('Deployment key has no uses left');
    // Every installer this server hands out sends one; without it the
    // computer could never authenticate a heartbeat afterwards.
    if (!dto.agentSecret) throw new BadRequestException('A deployment key enrolment needs the device secret');
    const business = await this.prisma.customer.findFirst({ where: { id: key.customerId, isArchived: false }, select: { id: true, tenantId: true } });
    if (!business || business.tenantId !== key.tenantId) throw new BadRequestException('Deployment key cannot be used');
    const active = key.mode === 'active';

    const existing = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(dk),
      select: { id: true, tenantId: true, agentSecretHash: true, endpointId: true, endpoint: { select: { id: true, tenantId: true, customerId: true, deploymentKeyId: true, status: true } } },
    });
    if (existing) {
      if (!existing.agentSecretHash || !this.secretMatches(existing.agentSecretHash, dto.agentSecret)) throw refused();
      const ep = existing.endpoint;
      if (ep.status === 'ARCHIVED') throw refused();
      if (!isUnassigned(ep)) {
        if (ep.customerId === key.customerId) return { enrolled: true, unchanged: true };
        throw refused();
      }
      if (!active && ep.deploymentKeyId === key.id) return { pending: true, unchanged: true };
    }

    const used = await this.prisma.$executeRaw`
      UPDATE "DeploymentKey" SET "useCount" = "useCount" + 1, "lastUsedAt" = now()
       WHERE "id" = ${key.id} AND "revokedAt" IS NULL AND "expiresAt" > now() AND "useCount" < "maxUses"`;
    if (used !== 1) throw new BadRequestException('Deployment key has no uses left');

    try {
      const siteId = active && key.siteId
        ? (await this.prisma.site.findFirst({ where: { id: key.siteId, customerId: key.customerId, isActive: true }, select: { id: true } }))?.id ?? null
        : null;
      const groupId = active && key.endpointGroupId
        ? (await this.prisma.endpointGroup.findFirst({
            where: { id: key.endpointGroupId, kind: 'STATIC', OR: [{ customerId: key.customerId }, { customerId: null, tenantId: key.tenantId }] },
            select: { id: true },
          }))?.id ?? null
        : null;
      const encryptedPassword = dto.password && dk.rustdeskId !== undefined ? this.encryptPassword(dto.password) : undefined;
      const placement = active
        ? { tenantId: key.tenantId, customerId: key.customerId, siteId, status: 'ACTIVE' as const, accessMode: key.accessMode }
        : { tenantId: null, customerId: null, siteId: null, status: 'PENDING_ENROLLMENT' as const };
      const common = {
        hostname: dto.hostname ?? null, platform: dto.platform ?? null, osVersion: dto.osVersion ?? null,
        lastSeenAt: new Date(), isOnline: true, deploymentKeyId: key.id, arrivedVia: 'deployment_key', sourceIp: ip ?? null,
      };

      let endpointId: string;
      if (existing) {
        endpointId = existing.endpointId;
        await this.prisma.endpoint.update({
          where: { id: endpointId },
          data: { ...common, ...placement, ...(dto.hostname ? { name: dto.hostname } : {}), ...(active ? { isManaged: true } : {}) },
        });
        await this.prisma.rustdeskNode.update({
          where: { id: existing.id },
          data: {
            tenantId: placement.tenantId, hostname: dto.hostname ?? undefined, platform: dto.platform ?? undefined, lastSeenAt: new Date(),
            ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
          },
        });
      } else {
        const created = await this.prisma.endpoint.create({
          data: { ...common, ...placement, name: dto.hostname ?? dk.rustdeskId ?? dk.managementId!, isManaged: active },
        });
        endpointId = created.id;
        await this.prisma.rustdeskNode.create({
          data: {
            tenantId: placement.tenantId, endpointId, ...nodeNames(dk), hostname: dto.hostname ?? null, platform: dto.platform ?? null,
            lastSeenAt: new Date(), agentSecretHash: this.hashSecret(dto.agentSecret), agentSecretSetAt: new Date(), pendingSecretHash: null, pendingSecretAt: null,
            ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
          },
        });
      }
      if (groupId) await this.prisma.endpointGroupMember.createMany({ data: [{ endpointGroupId: groupId, endpointId }], skipDuplicates: true });

      await this.audit.log({
        // A pending computer is not the business's yet: the row is platform-level.
        ...(active ? { tenantId: key.tenantId, customerId: key.customerId } : {}),
        actorIp: ip, action: 'DEPLOYMENT_KEY_USED', resource: 'endpoint', resourceId: endpointId,
        meta: {
          deploymentKeyId: key.id, keyName: key.name, mode: key.mode, outcome: active ? 'enrolled' : 'pending',
          ...deviceMeta(dk), hostname: dto.hostname ?? null, fromPool: !!existing,
          ...(siteId ? { siteId } : {}), ...(groupId ? { groupId } : {}),
        },
      });
      // Nothing about the business goes back to the installer.
      return active ? { enrolled: true } : { pending: true };
    } catch (e) {
      await this.prisma.$executeRaw`UPDATE "DeploymentKey" SET "useCount" = "useCount" - 1 WHERE "id" = ${key.id} AND "useCount" > 0`.catch(() => undefined);
      throw e;
    }
  }

  async heartbeat(dto: {
    rustdeskId?: string; managementId?: string; hostname?: string; platform?: string; osVersion?: string;
    agentVersion?: string; rustdeskVersion?: string; ipAddress?: string;
    password?: string; agentSecret?: string;
    loggedOnUser?: string; uptimeSeconds?: number; lastBootAt?: string;
    cpuLoadPercent?: number; memoryTotalMb?: number; memoryFreeMb?: number;
    systemDiskTotalMb?: number; systemDiskFreeMb?: number; bufferedMetrics?: Record<string, unknown>;
    rustdeskSessions?: number; updateNonce?: string;
    updateChannel?: 'signed' | 'legacy'; trustRootVersion?: number; targetsVersion?: number;
    agentActions?: string[]; agentSha256?: string; actionResults?: unknown[];
    patchPosture?: Record<string, unknown>; agentChat?: number;
    agentTray?: number; trayKeyId?: string;
    agentUpdateCheckedAt?: string; agentUpdateResult?: string;
    rustdeskPreflight?: unknown; agentSecretRotation?: number; agentEnrolmentIdentity?: number;
  }, remoteIp?: string) {
    // Names and versions as text, never control codes (0.32) — see device-text.ts.
    dto = withDeviceText(dto);
    // 0.256 (§258): a RustDesk ID or, for a headless computer, a management
    // ID: exactly one, before anything is looked up.
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A heartbeat names the computer by its RustDesk ID or its management ID, exactly one');
    const label = key.rustdeskId ?? key.managementId!;
    const node = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
    });

    // Identity check before anything is read or written. See secretMatches().
    let authenticated = false;
    if (node) {
      // 0.303 (§236): a node whose secret the agent's removal retired has no
      // bound secret but is not a legacy one: it is refused like a bound one
      // (the retired secret as secret_retired, another as a candidate), never
      // given liveness.
      if (node.agentSecretHash || node.retiredSecretHash) {
        if (!dto.agentSecret || !node.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
          // 0.201.0 (§198): the secret a rotation retired. Refused like any
          // other, but never recorded as a candidate: accepting it would
          // undo the rotation for whoever still holds the old secret. When
          // it was last offered is shown on the device page.
          if (dto.agentSecret && node.retiredSecretHash && this.secretMatches(node.retiredSecretHash, dto.agentSecret)) {
            await this.prisma.rustdeskNode.update({ where: { id: node.id }, data: { retiredSecretSeenAt: new Date() } })
              .catch(() => { /* best-effort: the refusal is what matters */ });
            await this.auditRejected(node.tenantId ?? null, node.endpointId ?? null, label, 'secret_retired');
            throw new UnauthorizedException('This device is not recognised');
          }
          if (dto.agentSecret) await this.recordCandidateSecret(node.id, node, dto.agentSecret, remoteIp, dto.password);
          await this.auditRejected(node.tenantId ?? null, node.endpointId ?? null, label, dto.agentSecret ? 'secret_mismatch' : 'secret_missing');
          throw new UnauthorizedException('This device is not recognised');
        }
        authenticated = true;
      }
      // A node with no stored secret is NOT bound here. It used to bind the
      // first secret offered, which made the secret worth nothing for exactly
      // the nodes that lacked one: whoever knew the RustDesk ID and heartbeated
      // first became the device — receiving rotations and setting the password
      // the console hands technicians. Binding happens only on a claim, which
      // redeems an operator-issued token. Until its installer is re-run with
      // one, such a node gets liveness and nothing else.
    }

    // Always accept the password sent by the endpoint. The prior first-write-
    // only guard caused a real usability bug: re-running the installer on a
    // machine that had already heartbeated set a NEW password on RustDesk
    // (via `rustdesk.exe --password`) but left the OLD password in the DB,
    // so the /connect flow shipped the wrong password to the client and
    // the "one click" required a manual password type. The security
    // tradeoff (an attacker who has already stolen an endpoint's RustDesk
    // ID could rotate the credential the endpoint sees) is acceptable:
    // they'd still need to also compromise the endpoint to use it, and
    // every change is audited.
    // Only from the device itself: an unauthenticated caller that could set
    // this would decide which password the console hands to technicians.
    const encryptedPassword = dto.password && authenticated ? this.encryptPassword(dto.password) : undefined;

    if (!node) {
      // Auto-create an unassigned endpoint + node in the pending pool.
      //
      // 0.185 (§175): the device secret here is one the caller chose, so it
      // proves nothing about who is asking — it only binds the row to whoever
      // sent it. Anyone can create a pool entry this way, which is how a
      // token-less installer arrives; what keeps it from being a row factory
      // is the cap below, globally and per source address, counted and
      // inserted under one advisory lock so parallel requests cannot pass it.
      if (!dto.agentSecret) {
        throw new UnauthorizedException('This device is not recognised');
      }
      // 0.256 (§258): a headless computer never lands in the pool on its own.
      // Its installer refuses to run without an enrolment token or deployment
      // key, so an unknown management ID is nobody's: refused, never a row.
      if (key.managementId !== undefined) {
        await this.auditRejected(null, null, label, 'management_id_unknown');
        throw new UnauthorizedException('This device is not recognised');
      }
      const rustdeskId = key.rustdeskId;
      const agentSecret = dto.agentSecret;
      const created = await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('rem0te-pool-create'))`;
        const pending = { tenantId: null, status: 'PENDING_ENROLLMENT' as const, arrivedVia: { in: ['heartbeat', 'install_script'] } };
        const [all, fromHere] = await Promise.all([
          tx.endpoint.count({ where: pending }),
          remoteIp ? tx.endpoint.count({ where: { ...pending, sourceIp: remoteIp } }) : Promise.resolve(0),
        ]);
        const refused = poolRefusal(all, fromHere);
        if (refused) return { refused };
        const endpoint = await tx.endpoint.create({
          data: {
            tenantId: null,
            name: dto.hostname ?? rustdeskId,
            hostname: dto.hostname ?? null,
            platform: dto.platform ?? null,
            osVersion: dto.osVersion ?? null,
            agentVersion: dto.agentVersion ?? null,
            ipAddress: dto.ipAddress ?? null,
            lastSeenAt: new Date(),
            isOnline: true,
            status: 'PENDING_ENROLLMENT',
            // 0.57: how it arrived, and from where, for the Unassigned page.
            arrivedVia: isInstallerCheckIn(dto) ? 'install_script' : 'heartbeat',
            sourceIp: remoteIp ?? null,
          },
        });
        await tx.rustdeskNode.create({
          data: {
            tenantId: null,
            endpointId: endpoint.id,
            rustdeskId,
            hostname: dto.hostname ?? null,
            platform: dto.platform ?? null,
            lastSeenAt: new Date(),
            agentSecretHash: this.hashSecret(agentSecret),
            agentSecretSetAt: new Date(),
            ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
          },
        });
        return { refused: null };
      });
      if (created.refused) {
        // Counted, not audited one by one (that would be the same row factory).
        this.logger.warn(`unassigned pool full (${created.refused}): a new computer was not added (limits ${POOL_MAX_PENDING} pending, ${POOL_MAX_PENDING_PER_SOURCE} per address)`);
        throw new HttpException({ code: 'POOL_FULL', reason: created.refused, message: 'This server is not accepting new unassigned computers right now. Install with an enrollment token or deployment key.' }, HttpStatus.TOO_MANY_REQUESTS);
      }
      // 0.185: nothing about hbbs. `rustdeskRegistered` told an anonymous
      // caller whether any RustDesk ID it chose was registered with this
      // server's hbbs; a computer just created learns it at its next heartbeat.
      return {
        found: false,
        authenticated: true,
      };
    }

    // Which agent this computer runs, sticky to signed (0.51,
    // common/agent-identity.ts, §64). Read before anything is written: on a
    // computer the signed agent reports from, a heartbeat that does not say
    // `signed` — an installer's own check-in, or a leftover standard
    // heartbeat — keeps liveness and nothing else.
    const now = new Date();
    const identity = authenticated && node.endpointId
      ? await this.prisma.endpoint.findUnique({ where: { id: node.endpointId }, select: { updateChannel: true, signedSeenAt: true, legacySeenAt: true, customerId: true, tenantId: true, agentUpdateCheckedAt: true, hostname: true, linuxWorkerSeenAt: true, linuxWorkerEnrolmentIdentity: true } })
      : null;
    // 0.305.1 (§210, §258): a Linux heartbeat's enrolment identity counts only when its worker, if one polled, reports it too.
    if (identity) dto = { ...dto, agentEnrolmentIdentity: linuxHeartbeatIdentity(dto.agentEnrolmentIdentity, identity) };
    // 0.57 (§70): a computer in the unassigned pool reports and is inspected,
    // and is handed nothing to do until it is adopted.
    const pooled = !!identity && isUnassigned(identity);
    const kind: HeartbeatKind = identity ? heartbeatKind(dto, identity, now) : dto.updateChannel === 'signed' ? 'signed' : 'standard';
    const mayAct = heartbeatMayAct(kind);

    // Liveness is recorded for anyone who knows the ID — it is only a
    // timestamp, and refusing it would take a fleet enrolled before device
    // secrets existed offline. Everything descriptive needs the secret.
    await this.prisma.rustdeskNode.update({
      where: { id: node.id },
      data: {
        lastSeenAt: new Date(),
        // The bound secret matched again, so any candidate recorded while it
        // did not is moot — and must not stay acceptable.
        ...(authenticated && node.candidateSecretHash && {
          candidateSecretHash: null, candidateSecretSeenAt: null, candidateSecretFirstAt: null,
          candidateSecretIp: null, candidateSecretConflict: false, candidatePassword: null,
        }),
        ...(authenticated && dto.hostname !== undefined && { hostname: dto.hostname }),
        ...(authenticated && dto.platform !== undefined && { platform: dto.platform }),
        ...(authenticated && dto.rustdeskVersion !== undefined && { version: dto.rustdeskVersion }),
        ...(authenticated && dto.rustdeskSessions !== undefined && {
          rdSessionsActive: dto.rustdeskSessions, rdSessionsObservedAt: new Date(),
        }),
        // 0.201.0 (§198): whether this computer's agent can rotate its device
        // secret, from its own heartbeat (never an installer's check-in).
        ...(authenticated && mayAct && carriesLiveSample(dto) && {
          secretRotationProtocol: dto.agentSecretRotation ?? null,
          // 0.215 (§210): whether its signed agent keeps the enrolment identity across a rotation.
          enrolmentIdentityProtocol: dto.agentEnrolmentIdentity ?? null,
        }),
        ...(encryptedPassword ? { permanentPassword: encryptedPassword } : {}),
        // A staged update clears once the endpoint reports the target version
        // or newer. Comparing reported-vs-target rather than assuming success
        // means a failed or partial install simply retries on the next
        // heartbeat. "Or newer" matters: the installer installs the latest
        // release, not the staged one, so an update staged for 1.5.0 that
        // installed 1.5.1 never matched exactly and re-ran the installer on
        // every heartbeat.
        ...(authenticated && mayAct &&
        node.updateRequestedAt &&
        node.updateTargetVersion &&
        dto.rustdeskVersion &&
        compareVersions(dto.rustdeskVersion, node.updateTargetVersion) >= 0
          ? { updateRequestedAt: null, updateTargetVersion: null, updateRequestSource: null, updateRequestedById: null, updateHoldReason: null, updateHoldAt: null, updatePolicyId: null }
          : {}),
        // A reinstall clears once the endpoint reports an agent matching this
        // server AND the request has been handed out at least once. Without
        // the dispatch half, a repair reinstall of an already-current agent
        // would be cancelled by the very heartbeat that collected it, and the
        // installer would never run.
        ...(authenticated && mayAct &&
        node.reinstallRequestedAt &&
        node.reinstallDispatchedAt &&
        (dto.agentVersion === this.platformVersion() || signedCheckedSince(dto, node.reinstallDispatchedAt))
          ? { reinstallRequestedAt: null, reinstallRequestedBy: null, reinstallDispatchedAt: null }
          : {}),
      },
    });

    // The tray (0.36). Signed: what agent-status.json says. Standard: only
    // with the key id on record — otherwise the heartbeat is told to pair.
    let trayProtocol: number | null = null;
    let trayPair = false;
    if (authenticated && mayAct && node.endpointId && (dto.agentTray ?? 0) >= 1) {
      if (dto.updateChannel === 'signed') {
        trayProtocol = dto.agentTray!;
      } else if (dto.agentTray! >= 2) {
        // 0.185 (§175): keys per Windows account, which the heartbeat script
        // pairs itself (TrayUserKey). No per-computer key is asked for.
        trayProtocol = dto.agentTray!;
      } else {
        const cur = await this.prisma.endpoint.findUnique({ where: { id: node.endpointId }, select: { trayKeyId: true } });
        if (cur?.trayKeyId && dto.trayKeyId === cur.trayKeyId) trayProtocol = dto.agentTray!;
        else trayPair = true;
      }
    }

    const updateData: Record<string, unknown> = {
      lastSeenAt: new Date(),
      isOnline: true,
      ...(authenticated && dto.hostname !== undefined && { hostname: dto.hostname }),
      ...(authenticated && dto.platform !== undefined && { platform: dto.platform }),
      ...(authenticated && dto.osVersion !== undefined && { osVersion: dto.osVersion }),
      // Accepted by the DTO since v0.8.x and dropped on the floor ever since:
      // there was no column, so the device page's "Agent" row showed a dash on
      // every machine ever enrolled. It is the fastest way to see that a
      // machine's agent is too old to collect an inventory.
      ...(authenticated && mayAct && dto.agentVersion !== undefined && { agentVersion: dto.agentVersion }),
      // The address decides where the machine appears on the dashboard map and
      // what the audit trail records, so it is the device's to report or nobody's.
      ...(authenticated && dto.ipAddress !== undefined && { ipAddress: dto.ipAddress }),
      // Where a pooled computer connects from: what an address-range rule matches.
      ...(pooled && remoteIp ? { sourceIp: remoteIp } : {}),
      // Update channel (0.24). Self-reported, and only ever used to decide what
      // the portal withholds from a legacy agent — claiming "signed" gets an
      // agent less from the portal, never more.
      // 0.51: only a heartbeat that may act writes these (heartbeatMayAct):
      // on a signed computer a report that does not say signed changes no
      // agent field, so it cannot turn the computer back into a standard one.
      ...(authenticated && kind === 'signed' && { signedSeenAt: now }),
      ...(authenticated && kind === 'legacy_on_signed' && {
        legacySeenAt: now,
        legacySeenVersion: deviceText(dto.agentVersion, 32) ?? null,
      }),
      ...(authenticated && mayAct && {
        updateChannel: dto.updateChannel === 'signed' ? 'signed' : 'legacy',
        trustRootVersion: dto.updateChannel === 'signed' ? dto.trustRootVersion ?? null : null,
        targetsVersion: dto.updateChannel === 'signed' ? dto.targetsVersion ?? null : null,
        trustReportedAt: new Date(),
        // Approved actions (0.26): only a signed agent can execute a plan, so
        // a legacy agent's claim is discarded rather than stored.
        agentActions: dto.updateChannel === 'signed' ? dto.agentActions ?? [] : [],
        agentSha256: dto.updateChannel === 'signed' ? dto.agentSha256 ?? null : null,
        // Chat (0.34): only the signed agent has a chat host.
        chatProtocol: dto.updateChannel === 'signed' ? dto.agentChat ?? null : null,
        trayProtocol,
      }),
      // Agent upgrade (0.34): the agent's own last update check, from
      // agent-status.json — the signed agent's, or a migrate run's on a
      // standard machine. Shown, never acted on; made inert like every other
      // device-reported string.
      ...(authenticated && mayAct && plausibleCheck(dto.agentUpdateCheckedAt) && {
        agentUpdateCheckedAt: new Date(dto.agentUpdateCheckedAt as string),
        agentUpdateResult: deviceText(dto.agentUpdateResult, 200) ?? null,
      }),
    };

    await this.prisma.endpoint.update({
      where: { id: node.endpointId },
      data: updateData,
    });

    // 0.284 (§291, dm.change-history-complete): the computer renamed itself.
    // Only from the agent that acts for it (an installer's check-in or a
    // leftover standard heartbeat may say it differently), only against a
    // stored name (the first one is a baseline), and in the inventory
    // history's own diff, case aside: Windows reports the same name in
    // either case.
    if (authenticated && mayAct && identity && typeof dto.hostname === 'string' && identity.hostname && dto.hostname.toLowerCase() !== identity.hostname.toLowerCase()) {
      const failed = await recordChanges(this.prisma, node.endpointId, identity.customerId ?? null, diffInventory({ hostname: identity.hostname }, { hostname: dto.hostname }));
      if (failed) this.logger.warn(`hostname history for ${node.endpointId}: ${String(failed)}`);
    }

    // 0.219 (§214, sec.windows-relay-repin): an administrator at a signed
    // Windows computer moved its relay pin with `rem0te-agent.exe repin`.
    // The agent says so in its last result; the first heartbeat carrying that
    // result (a check newer than the one stored) is recorded once. It is the
    // computer's own report — the portal neither asked for nor can cause a
    // re-pin — so it is audited as reported, never acted on.
    if (authenticated && mayAct && dto.updateChannel === 'signed' && relayRepinReported(dto, identity?.agentUpdateCheckedAt ?? null)) {
      await this.audit.log({
        tenantId: node.tenantId ?? undefined,
        action: 'AGENT_RELAY_REPINNED', resource: 'endpoint', resourceId: node.endpointId,
        meta: { ...deviceMeta(key), reportedResult: deviceText(dto.agentUpdateResult, 200) ?? null, checkedAt: dto.agentUpdateCheckedAt ?? null, reportedBy: 'device' },
      }).catch((e) => this.logger.warn(`Relay re-pin audit failed for ${node.endpointId}: ${String(e)}`));
    }

    // 0.51 (§64): a report that does not say signed, from a computer the
    // signed agent reports from, is answered with liveness and nothing else —
    // no install, reinstall, migration, automatic update or RustDesk update
    // meant for the standard path, no rotation, command, action or chat. The
    // installer's own check-ins still get the RustDesk registration answer
    // they wait for. A leftover standard heartbeat (it carries live state) is
    // recorded for the Agent card, audited at most once a day, and told to
    // hand over to the signed agent (`retireStandard`: a 0.51 standard
    // heartbeat then runs the installed signed agent's own `update`).
    if (authenticated && !mayAct) {
      if (kind === 'legacy_on_signed' && (!identity?.legacySeenAt || now.getTime() - identity.legacySeenAt.getTime() > DUAL_AUDIT_EVERY_MS)) {
        await this.audit.log({
          tenantId: node.tenantId ?? undefined,
          action: 'AGENT_DUAL_REPORT', resource: 'endpoint', resourceId: node.endpointId,
          meta: { ...deviceMeta(key), reportedChannel: dto.updateChannel ?? null, reportedVersion: deviceText(dto.agentVersion, 32) ?? null, signedSeenAt: identity?.signedSeenAt?.toISOString() ?? null },
        }).catch((e) => this.logger.warn(`Dual-agent audit failed for ${node.endpointId}: ${String(e)}`));
      }
      return {
        found: true, endpointId: node.endpointId, authenticated,
        rotate: null, updateRustdesk: null, reinstallAgent: null,
        commands: [], actions: [], actionAcks: [], patchPostureAck: null, patchScan: false,
        monitor: null, diagnostics: [], chat: null, tray: null,
        ...(kind === 'legacy_on_signed' ? { retireStandard: true } : {}),
        rustdeskRegistered: key.rustdeskId ? await this.peerRegisteredWithHbbs(key.rustdeskId) : null,
      };
    }

    // 0.57 (§70): the unassigned pool. Liveness, the live sample and the
    // automatic inventory (what the Unassigned page shows: identification and
    // hardware) — and nothing else: no rotation, no update or reinstall, no
    // migration, monitoring, diagnostic, action, patch scan, chat or tray.
    // The heartbeat changes nothing else here until a Platform Admin adopts
    // the computer (AdoptionService.adopt).
    if (authenticated && pooled) {
      let commands: { id: string; type: string; params: unknown }[] = [];
      try {
        await this.inventory.recordLiveState(node.endpointId, {
          loggedOnUser: dto.loggedOnUser, uptimeSeconds: dto.uptimeSeconds, lastBootAt: dto.lastBootAt, cpuLoadPercent: dto.cpuLoadPercent,
          memoryTotalMb: dto.memoryTotalMb, memoryFreeMb: dto.memoryFreeMb, systemDiskTotalMb: dto.systemDiskTotalMb, systemDiskFreeMb: dto.systemDiskFreeMb,
        });
        // Only the automatic collections: a person's request needs a tenant
        // (requesterStillAllowed) and fails before it is handed out. Never to
        // an installer's own check-in (0.68): it cannot run them.
        if (dto.updateChannel === 'signed' || carriesLiveSample(dto)) commands = await this.inventory.collectForHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Inventory step failed for pooled endpoint ${node.endpointId}: ${String(e)}`);
      }
      return {
        found: true, endpointId: node.endpointId, authenticated, pending: true,
        rotate: null, updateRustdesk: null, reinstallAgent: null,
        commands, actions: [], actionAcks: [], patchPostureAck: null, patchScan: false,
        monitor: null, diagnostics: [], chat: null, tray: null,
        rustdeskRegistered: key.rustdeskId ? await this.peerRegisteredWithHbbs(key.rustdeskId) : null,
      };
    }

    // The update-trust gate, read once per heartbeat (0.195). 0.202 (§194):
    // read before the rotation step, because a standard agent that may not
    // run portal code is not handed a RustDesk password change either, and
    // a rotation is recorded as delivered only when it is.
    const legacyChannel = dto.updateChannel !== 'signed';
    let trustGate: HeartbeatGate = 'pass';
    if (authenticated) trustGate = await this.updateTrust.gateForHeartbeat(legacyChannel ? 'legacy' : 'signed');
    const standardReadOnly = legacyChannel && !standardAgentMayRunCode(trustGate);
    // This computer's own migration nonce, when the migration step hands it one.
    let migrationNonce: string | null = null;

    // If a credential rotation is pending for this node, include the new
    // plaintext in the response. The endpoint applies it via
    // rustdesk.exe --password and POSTs to /enrollment/confirm-rotation.
    let rotate: { password: string; sha256: string } | null = null;
    const refreshed = authenticated && !standardReadOnly
      ? await this.prisma.rustdeskNode.findUnique({
          where: { id: node.id }, select: { pendingPassword: true },
        })
      : null;
    // 0.72 (§82): a managed computer's RustDesk password is the agent's. A
    // staged rotation waits while msa/managed.ts rotationHeld says so.
    if (refreshed?.pendingPassword && !(await this.msa.rotationHeld(node.endpointId))) {
      try {
        const plain = this.decryptPassword(refreshed.pendingPassword);
        const sha = createHash('sha256').update(plain).digest('hex');
        rotate = { password: plain, sha256: sha };
      } catch { /* ignore */ }
      // 0.162 (§153): durable evidence that the staged password was handed
      // to the device — the first time, for this staging. Delivered is not
      // done: only confirm-rotation is.
      if (rotate) {
        await this.prisma.rustdeskNode.updateMany({
          where: { id: node.id, pendingPassword: refreshed.pendingPassword, rotationDeliveredAt: null },
          data: { rotationDeliveredAt: new Date() },
        });
      }
    }

    // 0.201.0 (§198): a device-secret rotation someone asked for. A flag only:
    // the agent makes the new secret itself. Held while a signed plan is in
    // flight to this computer, because the plan names the computer's digest
    // and the agent would refuse it under a new one. 0.215 (§210): not held
    // for an agent that keeps its enrolment identity across the rotation
    // (enrolment-identity.ts): the digest the plan names does not change.
    let rotateSecret = false;
    if (authenticated && node.secretRotationRequestedAt && node.endpointId) {
      const inFlight = !rotationHeldByPlans(dto.agentEnrolmentIdentity)
        ? 0
        : await this.prisma.actionTarget.count({ where: { endpointId: node.endpointId, status: 'DISPATCHED' } });
      rotateSecret = rotationSignal({
        authenticated, mayAct, live: carriesLiveSample(dto), requested: true,
        protocol: dto.agentSecretRotation, inFlight,
      });
    }

    // Tell the endpoint to upgrade its RustDesk client when one is staged and
    // it is not already on the target. The endpoint re-runs the installer,
    // which is idempotent and pins whatever version this server serves.
    // v0.28: an "updates" pause (global, or this business) withholds both, and
    // is asked before anything records the request as delivered.
    const updatesHeld = authenticated
      ? !!(await this.containment.blocking('updates', (await this.prisma.endpoint.findUnique({ where: { id: node.endpointId }, select: { customerId: true } }))?.customerId ?? null))
      : false;
    let updateRustdesk: { targetVersion: string; nonce?: string } | null =
      authenticated && !updatesHeld &&
      node.updateRequestedAt &&
      node.updateTargetVersion &&
      !(dto.rustdeskVersion && compareVersions(dto.rustdeskVersion, node.updateTargetVersion) >= 0)
        ? { targetVersion: node.updateTargetVersion }
        : null;

    // v0.32: a request the business's update policy queued is handed out only
    // inside that policy's window — and, when the policy says so, not while a
    // session is open or someone is logged on. A request someone made by hand
    // (MANUAL, or anything staged before 0.32) still goes now. Fails closed:
    // if the policy cannot be read, the automatic request waits.
    if (updateRustdesk && node.updateRequestSource === 'POLICY') {
      const hold = await this.clientUpdates.holdForHeartbeat(
        { id: node.id, endpointId: node.endpointId, updateHoldReason: node.updateHoldReason },
        { rustdeskSessions: dto.rustdeskSessions, loggedOnUser: dto.loggedOnUser },
      ).catch((e) => { this.logger.warn(`Update policy check failed for ${node.endpointId}: ${String(e)}`); return 'error'; });
      if (hold) updateRustdesk = null;
    }

    // An operator-requested agent reinstall. Same mechanism as the RustDesk
    // upgrade — re-run the installer, which is idempotent and keeps the
    // machine's existing configuration, password and enrolment — but reachable
    // regardless of which RustDesk version the endpoint is on.
    let reinstallAgent: { targetVersion: string; nonce?: string } | null = null;
    if (authenticated && !updatesHeld && node.reinstallRequestedAt) {
      reinstallAgent = { targetVersion: this.platformVersion() };
      // Recorded before the response goes out, so a request is only ever
      // considered satisfiable after the endpoint has genuinely been told.
      // 0.210 (§205): never for a standard agent the heartbeat withholds it
      // from (standardAgentHandout, below): that was a dispatch recorded for
      // a reinstall that is never delivered.
      if (!node.reinstallDispatchedAt && !(legacyChannel && standardWorkUndeliverable(trustGate, 'reinstall'))) {
        await this.prisma.rustdeskNode.update({
          where: { id: node.id },
          data: { reinstallDispatchedAt: new Date() },
        }).catch(() => { /* best-effort: never cost the endpoint its heartbeat */ });
      }
    }

    // A staged rollout owns this computer's updates while it has a job here:
    // exact version, batch, window, backoff and evidence all come from it,
    // and the legacy one-click staging above must not also fire.
    let rolloutManaged = false;
    // 0.256 (§258): a RustDesk rollout has nothing to do on a headless computer.
    if (authenticated && key.rustdeskId !== undefined) {
      try {
        const managed = await this.rollouts.onHeartbeat({
          endpointId: node.endpointId, rustdeskId: key.rustdeskId, authenticated,
          rustdeskVersion: dto.rustdeskVersion, agentVersion: dto.agentVersion, updateNonce: dto.updateNonce,
          reportedPassword: !!dto.password, rdSessionsActive: dto.rustdeskSessions, contained: updatesHeld,
        });
        if (managed.managed) {
          rolloutManaged = true;
          updateRustdesk = managed.updateRustdesk ?? null;
          reinstallAgent = managed.reinstallAgent ?? null;
        }
      } catch (e) {
        this.logger.warn(`Rollout step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Containment of the legacy update path (0.24). A legacy agent acts on
    // either flag by piping the portal's windows.ps1 into a SYSTEM shell; in
    // signed_only it is handed nothing to run, or — when portal-mediated
    // migration is allowed — only the reinstall flag, which fetches the
    // migration script in place of an installer.
    // Read once per heartbeat (0.195), above: the migration step below takes the same answer.
    if (authenticated) {
      const gate = trustGate;
      if (gate === 'withhold' || gate === 'retired') {
        updateRustdesk = null;
        reinstallAgent = null;
      } else if (gate === 'migrate') {
        updateRustdesk = null;
        reinstallAgent = { targetVersion: this.platformVersion() };
      }
    }

    // Per-computer migration to the signed agent (0.34). Only this computer's
    // own open request is read; the nonce goes out with the reinstall flag,
    // and windows.ps1 serves the migration script for that nonce alone. The
    // request is held — not handed out — under an updates pause, in Signed
    // only without portal migration (the gate above said withhold), or while
    // a rollout owns this computer. A signed heartbeat completes it.
    if (authenticated) {
      try {
        const mig = await this.agentMigration.forHeartbeat({
          endpointId: node.endpointId, channel: dto.updateChannel === 'signed' ? 'signed' : 'legacy',
          updatesHeld, rolloutManaged,
          gate: trustGate,
        });
        if (mig) {
          migrationNonce = mig.nonce;
          updateRustdesk = null;
          reinstallAgent = { targetVersion: this.platformVersion(), nonce: mig.nonce };
        }
      } catch (e) {
        this.logger.warn(`Agent migration step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Automatic agent self-update (0.36). Last of the update steps on
    // purpose: it only ever ADDS a flag when nothing above is going out, and
    // never replaces one; the containment check below still has the final
    // word. It holds itself while a rollout owns the computer, a RustDesk
    // update or Reinstall is queued, a session is open, or the policy's
    // window is closed, and paces and caps its own attempts
    // (agent-auto-update/schedule.ts). A signed agent may also be told it may
    // run its own periodic update check (`agentSelfCheck`).
    let agentSelfCheck = false;
    // 0.51: an installer's own check-in (isInstallerCheckIn) starts no
    // automatic update — it reads nothing in its answer but the registration.
    if (authenticated && !updatesHeld && !isInstallerCheckIn(dto)) {
      try {
        const auto = await this.agentAuto.forHeartbeat({
          node,
          dto: { ...dto, platform: dto.platform ?? node.platform ?? undefined },
          updatesHeld, rolloutManaged, flagGoingOut: !!(updateRustdesk || reinstallAgent),
        });
        if (auto.flag && !updateRustdesk && !reinstallAgent) {
          if (auto.flag === 'updateRustdesk') updateRustdesk = { targetVersion: this.platformVersion() };
          else reinstallAgent = { targetVersion: this.platformVersion() };
        }
        agentSelfCheck = auto.selfCheck;
      } catch (e) {
        this.logger.warn(`Agent auto-update step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // v0.28: updates paused everywhere or for this business. Nothing is
    // started; a staged rollout simply does not advance on this computer.
    if (updatesHeld) {
      updateRustdesk = null;
      reinstallAgent = null;
    }

    // 0.202 (§194): the last word for a standard agent. Whatever the steps
    // above decided, it is handed no RustDesk update, no rotation, and a
    // reinstall flag only as its migration to the signed agent.
    if (authenticated && legacyChannel) {
      ({ updateRustdesk, reinstallAgent, rotate } = standardAgentHandout(trustGate, { updateRustdesk, reinstallAgent, rotate }, migrationNonce));
    }

    // Live session state, and whatever collection work is queued for this
    // machine. Both are gated on `authenticated` for the same reason the
    // descriptive fields above are: an anonymous caller that could write these
    // would decide what the console says is running on a customer's computer,
    // and an anonymous caller that could collect a command would decide what
    // that computer goes and reads.
    let commands: { id: string; type: string; params: unknown }[] = [];
    let metricsAck: string | null = null;
    if (authenticated) {
      // Inventory writes are best-effort: a malformed report, or a database
      // hiccup writing one, must not cost the endpoint its liveness ping. That
      // is what marks it offline on the dashboard.
      try {
        const live = await this.inventory.recordLiveState(node.endpointId, {
          loggedOnUser: dto.loggedOnUser,
          uptimeSeconds: dto.uptimeSeconds,
          lastBootAt: dto.lastBootAt,
          cpuLoadPercent: dto.cpuLoadPercent,
          memoryTotalMb: dto.memoryTotalMb,
          memoryFreeMb: dto.memoryFreeMb,
          systemDiskTotalMb: dto.systemDiskTotalMb,
          systemDiskFreeMb: dto.systemDiskFreeMb,
        });
        // Metric history (0.33): the same sanitised values, as one sample.
        // Inside the authenticated branch on purpose — a heartbeat without
        // the device secret writes no history (check-security-invariants §30).
        if (live) {
          await this.metrics.recordHeartbeat(node.endpointId, live)
            .catch((e) => this.logger.warn(`Metric sample failed for ${node.endpointId}: ${String(e)}`));
        }
        // 0.288 (agent.offline-metric-buffer, §295): what the signed agent
        // buffered while it could not reach us, after the live sample (which
        // wins its minute). Same authenticated branch; the device's clock is
        // corrected and clamped in metric-buffer.ts. A failure acknowledges
        // nothing, so the agent sends them again.
        if (dto.bufferedMetrics) {
          metricsAck = (await this.metrics.recordBuffered(node.endpointId, dto.bufferedMetrics)
            .catch((e) => { this.logger.warn(`Buffered metrics failed for ${node.endpointId}: ${String(e)}`); return { ack: null }; })).ack;
        }
        // 0.68: never to an installer's own check-in (Register, the
        // Test-Registered poll, the Rem0teEnrollment retry). It reads nothing
        // in the answer but the RustDesk registration, yet each hand-out
        // counted towards MAX_DISPATCHES: the poll runs every 5 seconds for up
        // to 90, so a slow RustDesk registration spent all four hand-outs of
        // the first inventory pass and the first update scan before the agent
        // ever beat. Both were then failed ("re-run the installer") and not
        // asked again for an hour, and Add device sat on "Inventory — not
        // received yet". The first real heartbeat stages and collects them.
        if (dto.updateChannel === 'signed' || carriesLiveSample(dto)) commands = await this.inventory.collectForHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Inventory step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Monitoring (0.29): the resource monitors read the sample just written,
    // and the agent is told which services and event queries to report on.
    // Best-effort for the same reason as inventory: never cost the liveness ping.
    let monitor: Awaited<ReturnType<MonitoringService['heartbeatConfig']>> = null;
    if (authenticated) {
      try {
        monitor = await this.monitoring.heartbeatStep(node.endpointId);
      } catch (e) {
        this.logger.warn(`Monitoring step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Event log collection (0.316, §327): which logs and levels to forward and
    // where this device read up to, only while its customer's policy is on.
    // Authenticated heartbeats only; best-effort like monitoring.
    let eventCollect: Awaited<ReturnType<EventCollectionService['forHeartbeat']>> = null;
    if (authenticated) {
      try {
        eventCollect = await this.eventCollection.forHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Event collection step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Diagnostics catalog (0.31): runs staged for this machine, as catalog
    // keys only. Authenticated heartbeats only, and best-effort like the rest.
    let diagnostics: { id: string; key: string; params?: unknown }[] = [];
    if (authenticated) {
      try {
        diagnostics = await this.diagnostics.forHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Diagnostics step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Session evidence from the remote side. Only an authenticated heartbeat,
    // and only for this machine's own sessions — see reconcileEndpointSignal.
    if (authenticated && dto.rustdeskSessions !== undefined) {
      await this.sessionEvents.reconcileEndpointSignal(node.endpointId, dto.rustdeskSessions, new Date())
        .catch((e) => this.logger.warn(`Session reconcile failed for ${node.endpointId}: ${String(e)}`));
    }

    // Approved actions (0.26): record what the agent reports about envelopes
    // it was handed, then hand it any that are due. Authenticated, signed
    // agents only — and the portal is only a courier here: the agent verifies
    // every envelope against the approval key from the signed update chain.
    let actions: { jobId: string; envelope: unknown }[] = [];
    let actionAcks: string[] = [];
    // Staged patching (0.27): take the signed agent's posture, and ask for a
    // new scan when the last one is stale or someone asked for one.
    let patchPostureAck: string | null = null;
    let patchScan = false;
    if (authenticated) {
      try {
        if (dto.actionResults?.length) actionAcks = await this.actions.recordResults(node.endpointId, dto.actionResults);
        if (dto.updateChannel === 'signed') actions = await this.actions.forHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Action step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
      if (dto.updateChannel === 'signed') {
        try {
          if (dto.patchPosture) patchPostureAck = await this.inventory.recordPatchPosture(node.endpointId, dto.patchPosture);
          patchScan = await this.inventory.patchScanDue(node.endpointId);
        } catch (e) {
          this.logger.warn(`Patch posture step failed for endpoint ${node.endpointId}: ${String(e)}`);
        }
      }
    }

    // Managed Secure Access readiness (0.69, §80): the signed agent's
    // read-only RustDesk preflight. Only an authenticated heartbeat on the
    // signed channel that may act — never a standard heartbeat, an
    // installer's check-in or a leftover report (those returned above), never
    // a pooled computer (returned above). A block that does not parse is
    // dropped and acknowledged with null; it never fails the heartbeat.
    let rustdeskPreflightAck: string | null = null;
    if (authenticated && mayAct && kind === 'signed' && dto.rustdeskPreflight !== undefined) {
      try {
        rustdeskPreflightAck = await this.msa.recordPreflight(node.endpointId, dto.rustdeskPreflight, dto.agentVersion, now);
      } catch (e) {
        this.logger.warn(`Readiness step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Managed Secure Access (0.72, §82): only an authenticated signed
    // heartbeat that may act, with MSA_GRANTS on and the computer in a
    // managed state, is told to run the grant poller. Never anyone else: an
    // older agent ignores the field, and a Legacy computer never sees it.
    let msaPoll = false;
    if (authenticated && mayAct && kind === 'signed') {
      try {
        msaPoll = await this.msa.pollWanted(node.endpointId);
      } catch (e) {
        this.logger.warn(`MSA step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // The remote worker (0.77, §87): only an authenticated signed heartbeat
    // that may act (and so not a pooled computer, which returned above), and
    // only while the computer has a live terminal, is told to start
    // `rem0te-agent.exe remote-worker`. An older agent ignores the field.
    let remotePoll = false;
    if (authenticated && mayAct && kind === 'signed') {
      try {
        remotePoll = await remoteWorkWanted(this.prisma, node.endpointId);
      } catch (e) {
        this.logger.warn(`Remote step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // Chat (0.34): whether a conversation is open, so the signed agent starts
    // its chat host. A flag only — no names, no text: the host fetches those
    // over /enrollment/chat/poll with the device secret. Asked only of an
    // authenticated signed agent that reports a chat protocol, so the rest of
    // the fleet's heartbeats cost no query.
    let chat: { open: boolean } | null = null;
    if (authenticated && ((dto.updateChannel === 'signed' && (dto.agentChat ?? 0) >= 1) || (trayProtocol ?? 0) >= 1)) {
      try {
        chat = await this.chat.forHeartbeat(node.endpointId);
      } catch (e) {
        this.logger.warn(`Chat step failed for endpoint ${node.endpointId}: ${String(e)}`);
      }
    }

    // An unauthenticated caller gets the liveness ack and nothing that would
    // tell it which record a RustDesk ID belongs to.
    if (!authenticated) {
      return { found: true, authenticated: false, rotate: null, updateRustdesk: null, reinstallAgent: null, commands: [] };
    }

    return {
      found: true,
      endpointId: node.endpointId,
      // False for a machine enrolled before device secrets existed. Its
      // installer needs re-running before the server will take anything it
      // says, or hand it a rotation.
      authenticated,
      rotate,
      ...(rotateSecret ? { rotateSecret: true } : {}),
      updateRustdesk,
      reinstallAgent,
      ...(agentSelfCheck ? { agentSelfCheck: true } : {}),
      commands,
      actions,
      actionAcks,
      patchPostureAck,
      patchScan,
      ...(rustdeskPreflightAck ? { rustdeskPreflightAck } : {}),
      // 0.288: present only when buffered samples were taken (older agents never see it).
      ...(metricsAck ? { metricsAck } : {}),
      ...(msaPoll ? { msaPoll: true } : {}),
      ...(remotePoll ? { remotePoll: true } : {}),
      monitor,
      // 0.316 (§327): present only while the customer collects (older agents never see it).
      ...(eventCollect ? { eventCollect } : {}),
      diagnostics,
      chat,
      // The tray (0.36): a standard computer whose tray key is missing or not
      // the one on record pairs again (POST /tray/pair, device secret).
      tray: trayPair ? { pair: true } : null,
      rustdeskRegistered: key.rustdeskId ? await this.peerRegisteredWithHbbs(key.rustdeskId) : null,
    };
  }

  /**
   * The device secret check every device-side route makes (0.34: the chat
   * routes), in one place: the node for this RustDesk ID must hold a secret
   * and the one offered must match it. A failure is audited exactly as the
   * other device routes audit theirs, and is the same 401.
   */
  /**
   * A refused device or tray authentication, recorded as one sealed
   * ENDPOINT_HEARTBEAT_REJECTED row at most once a minute per computer and
   * reason (per reason alone for an unknown ID), with how many were not
   * written (0.185, §175; common/rejection-audit.ts). The refusal itself is
   * never skipped: only its row.
   */
  async auditRejected(tenantId: string | null, endpointId: string | null, rustdeskId: string | null, reason: string): Promise<void> {
    const v = this.rejections.admit(RejectionGate.keyOf(endpointId, reason), Date.now());
    if (!v.write) return;
    await this.audit.log({
      tenantId: tenantId ?? undefined,
      action: 'ENDPOINT_HEARTBEAT_REJECTED',
      resource: 'endpoint', resourceId: endpointId ?? undefined,
      meta: { ...(rustdeskId ? { rustdeskId } : {}), reason, ...(v.suppressed ? { suppressed: v.suppressed } : {}) },
    });
  }

  async authenticateDevice(rustdeskId: string, agentSecret: string | undefined, reason: string) {
    return this.authenticateDeviceKey({ rustdeskId }, agentSecret, reason);
  }

  /** 0.256 (§258): the same check for either name (RustDesk ID or management ID). */
  async authenticateDeviceKey(key: DeviceKey, agentSecret: string | undefined, reason: string) {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true },
    });
    if (!node?.agentSecretHash || !agentSecret || !this.secretMatches(node.agentSecretHash, agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, key.rustdeskId ?? key.managementId!, reason);
      throw new UnauthorizedException('This device is not recognised');
    }
    // A node not (or no longer) attached to a computer has no chat to serve.
    if (!node.endpointId) throw new NotFoundException('This device is not attached to a computer');
    return { endpointId: node.endpointId, tenantId: node.tenantId };
  }

  /**
   * POST /enrollment/worker/poll (0.256, §258, linux.management-worker): the
   * signed Linux management worker. Authenticated exactly as every device
   * route is, by the device secret and the computer's one name (RustDesk ID
   * or, headless, management ID). It records only what the worker says about
   * itself, takes the results of plans it ran, and hands it the Linux
   * actions due for this computer through the one delivery path
   * (ActionsService.forHeartbeat, channel linux_worker). It is not a
   * heartbeat: nothing here marks the computer online, moves lastSeenAt or
   * takes inventory, which stay the read-only sh agent's.
   *
   * A pooled computer (§70) or an archived one is handed nothing. A computer
   * that is not Linux is refused: the worker is a Linux binary, and a
   * Windows computer's secret must not make Linux plans look runnable there.
   */
  async workerPoll(dto: {
    rustdeskId?: string; managementId?: string; agentSecret: string; workerVersion: string; workerSha256: string;
    arch: 'amd64' | 'arm64'; actions: string[]; actionResults: unknown[]; agentEnrolmentIdentity?: number;
    workerUpdate?: string; workerOs?: 'linux' | 'macos';
  }) {
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A worker names the computer by its RustDesk ID or its management ID, exactly one');
    const dev = await this.authenticateDeviceKey(key, dto.agentSecret, 'worker_poll_unauthenticated');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: dev.endpointId }, select: { id: true, tenantId: true, customerId: true, status: true, platform: true } });
    if (!ep) throw new NotFoundException('This device is not attached to a computer');
    // 0.310 (macos.management-worker): the macOS worker on a Mac, the Linux worker on Linux, each only there.
    const mac = isMacPlatform(ep.platform);
    if (!isLinuxPlatform(ep.platform) && !mac) throw new BadRequestException('The management worker runs on Linux computers only (and, as the macOS worker, on Macs)');
    if ((dto.workerOs === 'macos') !== mac) throw new BadRequestException('This worker is not built for this computer\'s platform');
    await this.prisma.endpoint.update({
      where: { id: ep.id },
      data: mac ? {
        // What the macOS worker says about itself; it reports no action.
        macosWorkerVersion: deviceText(dto.workerVersion, 32) ?? null, macosWorkerSha256: dto.workerSha256, macosWorkerArch: dto.arch,
        macosWorkerSeenAt: new Date(), ...(dto.workerUpdate ? { macosWorkerUpdate: dto.workerUpdate } : {}),
      } : {
        linuxWorkerVersion: deviceText(dto.workerVersion, 32) ?? null, linuxWorkerSha256: dto.workerSha256, linuxWorkerArch: dto.arch,
        linuxWorkerActions: reportedLinuxActions(dto.actions), linuxWorkerSeenAt: new Date(),
        // 0.305.1 (§210, §258): whether the worker names itself by the carried enrolment identity.
        linuxWorkerEnrolmentIdentity: dto.agentEnrolmentIdentity ?? null,
        // 0.308 (§312): its last signed self-update, as it reports it.
        ...(dto.workerUpdate ? { linuxWorkerUpdate: dto.workerUpdate } : {}),
      },
    });
    let actions: { jobId: string; envelope: unknown; script?: { content: string } }[] = [];
    let actionAcks: string[] = [];
    let updateWorker = false;
    // 0.310: a Mac is handed no plan and no result is taken from it (its catalog is empty).
    if (!mac && !isUnassigned(ep) && ep.status !== 'ARCHIVED') {
      try {
        if (dto.actionResults.length) actionAcks = await this.actions.recordResults(ep.id, dto.actionResults);
        // 0.309.1: a linux.script.run plan's approved bytes go beside it; the worker checks them against the signed SHA-256.
        actions = (await this.actions.forWorker(ep.id)).map((a) => ({ jobId: a.jobId, envelope: a.envelope, ...(a.script ? { script: a.script } : {}) }));
      } catch (e) {
        this.logger.warn(`Worker step failed for endpoint ${ep.id}: ${String(e)}`);
      }
    }
    if (!isUnassigned(ep) && ep.status !== 'ARCHIVED') {
      // 0.308 (§312, dm.agent-update on Linux): ask the worker to update
      // itself from the signed chain, never under an updates pause. 0.310:
      // the macOS worker too, against its own signed targets.
      try {
        const held = !!(await this.containment.blocking('updates', ep.customerId ?? null));
        updateWorker = !held && await this.agentAuto.forWorker({ endpointId: ep.id, workerSha256: dto.workerSha256, arch: dto.arch, platform: mac ? 'macos' : 'linux' });
      } catch (e) {
        this.logger.warn(`Worker update step failed for endpoint ${ep.id}: ${String(e)}`);
      }
    }
    return { endpointId: ep.id, actions, actionAcks, ...(updateWorker ? { updateWorker: true } : {}) };
  }

  /** 0.250 (§251): see ActionsService.sweepSilentRemovals; run with the stale sweep. */
  async sweepSilentRemovals(now = new Date()) {
    return this.actions.sweepSilentRemovals(now);
  }

  /**
   * 0.240 (§236, dm.windows-agent-removal): the signed Windows agent's last
   * report, sent by `rem0te-agent.exe uninstall` after an administrator at
   * the computer removed it. Device secret required (authenticateDevice
   * audits a refusal). The record and its history stay until someone
   * archives or forgets the computer. From 0.303 (the owner's decision of
   * 2026-12-27) the secret it was sent with is retired in the same
   * transaction as the audit row (retireRemovedSecret), so a copy of it
   * authenticates nothing afterwards. Both land or neither (503
   * AUDIT_UNAVAILABLE), so the command's summary never claims a record that
   * is not there.
   */
  async agentRemoved(dto: { rustdeskId: string; agentSecret: string; operator: string; rustdesk: string; leftovers: number; failed: number; jobId?: string }) {
    const dev = await this.authenticateDevice(dto.rustdeskId, dto.agentSecret, 'agent_removed_unauthenticated');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: dev.endpointId }, select: { customerId: true, hostname: true } });
    // 0.250 (§251): the console's approved removal (windows.agent.remove)
    // names its job. The job's outcome and this same audit row land together
    // in ActionsService.recordRemovalFromDevice, or the agent is told 503.
    const secretHash = this.hashSecret(dto.agentSecret);
    if (dto.jobId) return this.actions.recordRemovalFromDevice(dev, ep, { ...dto, jobId: dto.jobId, rustdesk: dto.rustdesk as RemovalReport['rustdesk'], operator: deviceText(dto.operator, 64) ?? null }, secretHash);
    try {
      await this.prisma.$transaction(async (tx) => {
        await tx.activityLog.create({ data: this.audit.entry({
          tenantId: dev.tenantId ?? undefined,
          customerId: ep?.customerId ?? undefined,
          action: 'AGENT_REMOVED_AT_DEVICE', resource: 'endpoint', resourceId: dev.endpointId,
          meta: {
            rustdeskId: dto.rustdeskId, hostname: ep?.hostname ?? null, reportedBy: 'device',
            operator: deviceText(dto.operator, 64) ?? null, rustdesk: dto.rustdesk, leftovers: dto.leftovers, failed: dto.failed,
          },
        }) });
        await retireRemovedSecret(tx, dev.endpointId, secretHash);
      });
    } catch (e) {
      this.logger.error(`agent-removed for endpoint ${dev.endpointId} not recorded: ${(e as Error).message}`);
      throw new ServiceUnavailableException({ code: 'AUDIT_UNAVAILABLE', message: 'This was not done: the audit log could not be written. Try again shortly.' });
    }
    return { recorded: true };
  }

  /**
   * The agent's monitor report (0.29). Device secret required: a report is
   * evidence the console acts on, and without the secret anyone who knows a
   * RustDesk ID could raise — or clear — a customer's alerts.
   */
  async monitorReport(dto: { rustdeskId: string; agentSecret: string; services?: unknown[]; events?: unknown[] }) {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { rustdeskId: dto.rustdeskId },
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, dto.rustdeskId, 'monitor_report_unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    return this.monitoring.ingestReport(node.endpointId, { services: dto.services, events: dto.events });
  }

  /**
   * The agent's collected event log batch (0.316, §327). Device secret
   * required, exactly as for a monitor report: without it anyone who knows a
   * RustDesk ID could write event records into a customer's search. What is
   * kept, and whether anything is, is the customer's policy
   * (EventCollectionService.ingest): a device cannot turn collection on.
   */
  async eventCollect(dto: { rustdeskId: string; agentSecret: string; events: unknown[] }) {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { rustdeskId: dto.rustdeskId },
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, dto.rustdeskId, 'event_collect_unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    return this.eventCollection.ingest(node.endpointId, dto.events);
  }

  /**
   * The agent reporting on a diagnostic run (0.31). Device secret required,
   * exactly as for command-result: a result is evidence the console shows,
   * and without the secret anyone who knows a RustDesk ID could write it.
   */
  async diagnosticResult(dto: { rustdeskId: string; agentSecret: string; runId: string; key: string; state: string; result?: unknown; error?: string }) {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { rustdeskId: dto.rustdeskId },
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, dto.rustdeskId, 'diagnostic_result_unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    return this.diagnostics.report(node.endpointId, dto);
  }

  /**
   * An endpoint reporting the result of a command it was handed.
   *
   * Public by nature — a machine speaks here, not a person — so the device
   * secret is not optional the way it is on the heartbeat. A heartbeat without
   * one still has a job (recording liveness for a fleet enrolled before
   * secrets existed); a command result without one has none, and accepting it
   * would let anyone who knows a RustDesk ID write a customer's event log
   * contents into the console.
   */
  async commandResult(dto: {
    rustdeskId?: string; managementId?: string; agentSecret: string; commandId: string; ok: boolean;
    error?: string; inventory?: unknown; updates?: unknown; events?: unknown;
  }) {
    // 0.256 (§258): either name, exactly one.
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A command result names the computer by its RustDesk ID or its management ID, exactly one');
    const node = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, key.rustdeskId ?? key.managementId!, 'command_result_unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }

    return this.inventory.completeCommand(node.endpointId, dto.commandId, {
      ok: dto.ok,
      error: dto.error,
      inventory: dto.inventory,
      updates: dto.updates,
      events: dto.events,
    });
  }

  /**
   * Does this heartbeat come from the machine it claims to be?
   *
   * `/enrollment/heartbeat` is necessarily unauthenticated — it is called by a
   * machine, not a person — and it used to take the RustDesk ID as proof of
   * identity. That number is printed in the RustDesk window and handed to
   * every technician who connects, so anyone who had seen one could collect
   * that machine's pending password rotation in plaintext, overwrite the
   * password the console hands out, and rewrite its hostname and address.
   *
   * The agent now sends a per-device secret. A node with a stored hash requires
   * a match; a node without one is bound only by a claim (an operator-issued
   * token), so re-running its installer is how such a machine authenticates.
   * A caller that offers nothing is not the device as far as this server is
   * concerned, and gets a liveness ping and nothing else.
   */
  /**
   * This server's version, as the agent should report after a reinstall.
   *
   * Read from disk per call rather than cached: an in-app update rewrites
   * version.json, and a stale cache here would keep handing out a reinstall
   * request that can never be satisfied because the target it compares
   * against no longer matches what a fresh installer bakes in.
   */
  private platformVersion(): string {
    try {
      const file = process.env.VERSION_FILE
        ?? path.join(process.env.PROJECT_ROOT ?? process.cwd(), 'version.json');
      const v = JSON.parse(readFileSync(file, 'utf8')) as { version?: string };
      return v.version ?? 'unknown';
    } catch {
      return 'unknown';
    }
  }

  /**
   * Remember the secret a rejected heartbeat offered, so an operator can
   * accept it (EndpointsService.acceptDeviceSecret). Nothing here trusts it.
   *
   * The legitimate case is one machine offering one new secret every three
   * minutes. Anyone else who knows the RustDesk ID can offer a secret too, but
   * not without the real machine continuing to offer its own — so a different
   * secret arriving while the current candidate is still live marks the
   * candidate as conflicted, and a conflicted candidate cannot be accepted
   * until one secret has held alone for CANDIDATE_SETTLE_MS.
   */
  private async recordCandidateSecret(
    nodeId: string,
    node: { candidateSecretHash: string | null; candidateSecretSeenAt: Date | null;
      candidateSecretFirstAt: Date | null; candidateSecretConflict: boolean },
    offered: string,
    remoteIp?: string,
    offeredPassword?: string,
  ) {
    const now = new Date();
    // The password travels with the secret it came with. A later request with
    // the same secret but no password (the installer's registration check, a
    // heartbeat whose state file lost it) must not erase it; a different
    // secret starts over, so one machine's password can never be accepted
    // under another's secret.
    const pw = offeredPassword ? { candidatePassword: this.encryptPassword(offeredPassword) } : {};
    const hash = this.hashSecret(offered);
    const same = !!node.candidateSecretHash && this.secretMatches(node.candidateSecretHash, offered);
    const live = !!node.candidateSecretSeenAt &&
      now.getTime() - node.candidateSecretSeenAt.getTime() < CANDIDATE_LIVE_MS;
    const data = same
      ? {
          candidateSecretSeenAt: now,
          candidateSecretIp: remoteIp ?? null,
          ...pw,
          // A conflict clears once the same secret has been the only one
          // offered for long enough.
          ...(node.candidateSecretConflict && node.candidateSecretFirstAt &&
            now.getTime() - node.candidateSecretFirstAt.getTime() >= CANDIDATE_SETTLE_MS
            ? { candidateSecretConflict: false } : {}),
        }
      : {
          candidateSecretHash: hash,
          candidateSecretSeenAt: now,
          candidateSecretFirstAt: now,
          candidateSecretIp: remoteIp ?? null,
          candidateSecretConflict: !!node.candidateSecretHash && live,
          candidatePassword: null,
          ...pw,
        };
    await this.prisma.rustdeskNode.update({ where: { id: nodeId }, data })
      .catch(() => { /* best-effort: the rejection itself is what matters */ });
  }

  private hashSecret(secret: string): string {
    return createHash('sha256').update(secret).digest('hex');
  }

  private secretMatches(stored: string, offered: string): boolean {
    const a = Buffer.from(stored, 'utf8');
    const b = Buffer.from(this.hashSecret(offered), 'utf8');
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private decryptPassword(data: string): string {
    const [ivHex, tagHex, encHex] = data.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const tag = Buffer.from(tagHex, 'hex');
    const enc = Buffer.from(encHex, 'hex');
    const decipher = createDecipheriv('aes-256-gcm', this.encKey, iv, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    return decipher.update(enc).toString('utf8') + decipher.final('utf8');
  }

  // Confirm a pending rotation. Called by the endpoint after it applied
  // the new password. rustdeskId + digest are the only inputs; the server
  // computes the expected digest from its own pending ciphertext.
  async confirmRotation(rustdeskId: string, passwordSha256: string, agentSecret?: string) {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { rustdeskId },
      select: { id: true, tenantId: true, endpointId: true, pendingPassword: true, agentSecretHash: true },
    });
    if (!node?.pendingPassword) return { confirmed: false, reason: 'no_pending' };
    // A rotation is only ever handed to an authenticated device, so only an
    // authenticated device can confirm one.
    if (!node.agentSecretHash || !agentSecret || !this.secretMatches(node.agentSecretHash, agentSecret)) {
      throw new UnauthorizedException('This device is not recognised');
    }
    // 0.207 (§201): a refused confirmation from the authenticated device is
    // the one failure the device itself reports. It is recorded
    // (ENDPOINT_CREDENTIAL_ROTATION_FAILED, the reason, never a password or a
    // digest) so the Offboarding page can say "failed" from a real record;
    // the rotation stays staged and is offered again.
    const refuse = async (reason: 'decrypt_failed' | 'digest_mismatch') => {
      await this.audit.log({
        tenantId: node.tenantId ?? undefined, action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED',
        resource: 'endpoint', resourceId: node.endpointId, meta: { reason },
      });
      return { confirmed: false, reason };
    };
    let plain: string;
    try { plain = this.decryptPassword(node.pendingPassword); }
    catch { return refuse('decrypt_failed'); }
    const expected = createHash('sha256').update(plain).digest('hex');
    if (expected !== passwordSha256) return refuse('digest_mismatch');

    // Conditional on the pending password read (0.162): a newer rotation
    // staged in between is not acknowledged by this confirmation.
    const swapped = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, pendingPassword: node.pendingPassword },
      data: {
        permanentPassword: node.pendingPassword,
        pendingPassword: null,
        pendingPasswordAt: null,
        // 0.162 (§153): the last acknowledgement by the device, kept on the
        // node, so it no longer depends on a best-effort audit row.
        rotationAckAt: new Date(),
      },
    });
    if (swapped.count !== 1) return { confirmed: false, reason: 'superseded' };
    await this.audit.log({
      tenantId: node.tenantId ?? undefined,
      action: 'ENDPOINT_CREDENTIAL_ROTATED',
      resource: 'endpoint', resourceId: node.endpointId,
    });
    return { confirmed: true };
  }

  /**
   * Device-secret rotation, step 3 (§198; secret-rotation.ts): the agent,
   * authenticated by its CURRENT secret, names the SHA-256 of the new secret
   * it has made. Only while someone asked for a rotation. The digest is kept
   * as pendingSecretHash and nothing else changes: the current secret stays
   * the only one any route accepts until the agent proves it holds the new
   * one (confirmSecretRotation). The same digest again (a lost answer) is
   * accepted again; a different one replaces it, authenticated the same way.
   */
  async proposeSecretRotation(dto: { rustdeskId?: string; managementId?: string; agentSecret: string; newSecretSha256: string }) {
    // 0.256 (§258): either name, exactly one.
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A rotation names the computer by its RustDesk ID or its management ID, exactly one');
    const node = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
      select: { id: true, tenantId: true, endpointId: true, agentSecretHash: true, retiredSecretHash: true, pendingSecretHash: true, secretRotationRequestedAt: true },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, key.rustdeskId ?? key.managementId!, 'rotate_secret_unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    if (!node.endpointId) throw new NotFoundException('This device is not attached to a computer');
    if (!node.secretRotationRequestedAt) return { accepted: false, reason: 'not_requested' };
    const digest = dto.newSecretSha256;
    if (digest === node.agentSecretHash || digest === node.retiredSecretHash) return { accepted: false, reason: 'not_new' };
    if (node.pendingSecretHash === digest) return { accepted: true };
    // Conditional on the secret that authenticated this call still being the
    // bound one, and the request still standing.
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, agentSecretHash: node.agentSecretHash, secretRotationRequestedAt: { not: null } },
      data: { pendingSecretHash: digest, pendingSecretAt: new Date() },
    });
    if (r.count !== 1) return { accepted: false, reason: 'superseded' };
    await this.audit.log({
      tenantId: node.tenantId ?? undefined,
      action: 'ENDPOINT_DEVICE_SECRET_ROTATION_PROPOSED',
      resource: 'endpoint', resourceId: node.endpointId,
      meta: { ...deviceMeta(key), replacedEarlierProposal: !!node.pendingSecretHash },
    });
    return { accepted: true };
  }

  /**
   * Device-secret rotation, step 4 (§198): the agent presents the new secret.
   * If it is the pending one, it becomes the bound secret and the old one is
   * retired, in one update conditional on both. If it is already the bound
   * secret, the agent is retrying after an answer it never received, and it
   * is told so again. Anything else is refused (401): the agent drops that
   * secret and keeps the one it has.
   */
  async confirmSecretRotation(dto: { rustdeskId?: string; managementId?: string; agentSecret: string; enrolmentIdentity?: number }) {
    // 0.256 (§258): either name, exactly one.
    const key = deviceKeyOf(dto);
    if (!key) throw new BadRequestException('A rotation names the computer by its RustDesk ID or its management ID, exactly one');
    const node = await this.prisma.rustdeskNode.findUnique({
      where: deviceWhere(key),
      select: {
        id: true, tenantId: true, endpointId: true, agentSecretHash: true, pendingSecretHash: true,
        secretRotationRequestedAt: true, secretRotationRequestedById: true,
        enrolmentSecretSha256: true, enrolmentIdentityProtocol: true,
      },
    });
    if (node?.agentSecretHash && this.secretMatches(node.agentSecretHash, dto.agentSecret)) {
      // The answer that was lost, again: whether the identity was kept is
      // whether one is held apart from the bound secret (§210).
      return { confirmed: true, keepEnrolment: node.enrolmentSecretSha256 !== null };
    }
    if (!node?.agentSecretHash || !node.pendingSecretHash || !node.endpointId || !this.secretMatches(node.pendingSecretHash, dto.agentSecret)) {
      await this.auditRejected(node?.tenantId ?? null, node?.endpointId ?? null, key.rustdeskId ?? key.managementId!, 'rotate_secret_confirm_unknown');
      throw new UnauthorizedException('This device is not recognised');
    }
    // 0.215 (§210): the identity is carried only when the signed agent said it
    // honours it and this confirm asks for it. The answer says which, as a
    // flag: the agent records the digest of its own secret, never ours.
    const keepEnrolment = rotationCarriesIdentity({ nodeProtocol: node.enrolmentIdentityProtocol, confirmAsked: dto.enrolmentIdentity });
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { id: node.id, agentSecretHash: node.agentSecretHash, pendingSecretHash: node.pendingSecretHash },
      data: {
        agentSecretHash: node.pendingSecretHash,
        agentSecretSetAt: new Date(),
        retiredSecretHash: node.agentSecretHash,
        enrolmentSecretSha256: enrolmentAfterRotation({ agentSecretHash: node.agentSecretHash, enrolmentSecretSha256: node.enrolmentSecretSha256 }, keepEnrolment),
        retiredSecretSeenAt: null,
        pendingSecretHash: null, pendingSecretAt: null,
        secretRotationRequestedAt: null, secretRotationRequestedById: null,
        // A candidate recorded under the old binding means nothing now.
        candidateSecretHash: null, candidateSecretSeenAt: null, candidateSecretFirstAt: null,
        candidateSecretIp: null, candidateSecretConflict: false, candidatePassword: null,
      },
    });
    if (r.count !== 1) return { confirmed: false, reason: 'superseded' };
    await this.audit.log({
      tenantId: node.tenantId ?? undefined,
      action: 'ENDPOINT_DEVICE_SECRET_ROTATED',
      resource: 'endpoint', resourceId: node.endpointId,
      meta: {
        ...deviceMeta(key),
        requestedAt: node.secretRotationRequestedAt?.toISOString() ?? null,
        requestedById: node.secretRotationRequestedById ?? null,
        identityKept: keepEnrolment,
      },
    });
    return { confirmed: true, keepEnrolment };
  }


  /**
   * Ask hbbs whether a peer has ever completed registration.
   *
   * This is the difference between "RustDesk is installed and configured" and
   * "RustDesk can actually be connected to". An endpoint can hold a perfect
   * config on disk, heartbeat us over 443 every 3 minutes, and still never
   * reach 21116 — which is indistinguishable from offline in the UI and lets
   * the installer report success for a machine nobody can connect to.
   *
   * hbbs (OSS) exposes no API, so its SQLite peer table is the only source of
   * truth. We shell out to the sqlite3 CLI rather than take a dependency:
   * node:sqlite did not exist on the Node 20 this service ran under until
   * 0.196.0, is still experimental on 22, and
   * better-sqlite3 would mean a compiled native module for one read-only
   * query.
   *
   * Since 0.34 the read is shared: one sqlite3 reads every digits-only peer ID
   * at most once per HBBS_PEER_CACHE_SECONDS (default 10, clamped to 1–30) and
   * every heartbeat in that window answers from it — see hbbs-peer-snapshot.ts
   * for why that cannot make an unregistered ID look registered for longer
   * than the window. It was one process per heartbeat, which was most of the
   * API's CPU at 5,000 computers.
   *
   * Returns null — never throws, never false — when the question cannot be
   * answered (hbbs on another host, file unreadable, sqlite3 absent, WAL
   * unreadable). Callers MUST treat null as "unknown", not as a failure:
   * refusing an install because we could not read a file would be worse than
   * the bug this exists to catch. A failed read discards any earlier snapshot,
   * so it is null for everyone, never an older answer.
   */
  async peerRegisteredWithHbbs(rustdeskId: string): Promise<boolean | null> {
    return this.hbbsPeers.has(rustdeskId);
  }

  private _hbbsPeers: HbbsPeerSnapshot | null = null;
  private get hbbsPeers(): HbbsPeerSnapshot {
    if (!this._hbbsPeers) {
      const dbPath =
        this.config.get<string>('RUSTDESK_DB_PATH') ??
        '/var/lib/rustdesk-server/db_v2.sqlite3';
      const seconds = Number(this.config.get<string>('HBBS_PEER_CACHE_SECONDS'));
      this._hbbsPeers = new HbbsPeerSnapshot(
        async () => {
          // 0.325.0 (§348): the absolute tool, no shell, a minimal environment.
          // 5,000 IDs are ~60 KB; 16 MB is over a million.
          const r = await runFixed(SQLITE3_PATH, [`file:${dbPath}?mode=ro`, PEER_SNAPSHOT_SQL], { timeoutMs: 3000, maxBytes: 16 * 1024 * 1024 });
          // Thrown, as before: the snapshot keeps hbbs out of the answer and falls back to the heartbeat.
          if (r.error || r.status !== 0) throw new Error(`hbbs peer read failed (${r.error ?? `exit ${r.status}`})`);
          return parsePeerIds(r.stdout);
        },
        Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : undefined,
      );
    }
    return this._hbbsPeers;
  }

  /**
   * Liveness from two sources: the agent heartbeat (lastSeenAt) and hbbs.
   * A machine RustDesk can reach is online even when its agent is silent —
   * calling it offline sent operators to the machine for nothing. hbbs being
   * unreachable degrades to heartbeat-only, exactly the old behaviour.
   * lastSeenAt stays the agent's own check-in, so a dead agent is still
   * visible on the device page.
   */
  // The window is common/connectivity.ts's HEARTBEAT_STALE_MS, which the console's
  // "agent silent" state uses too (0.35). The rule itself is unchanged.
  async markStaleEndpointsOffline(thresholdMinutes = HEARTBEAT_STALE_MS / 60_000) {
    const cutoff = new Date(Date.now() - thresholdMinutes * 60 * 1000);
    // 0.256: only computers with RustDesk have an hbbs presence; a headless
    // one is online by its heartbeat alone.
    const nodes = (await this.prisma.rustdeskNode.findMany({
      where: { rustdeskId: { not: null } },
      select: { rustdeskId: true, endpointId: true },
    })).map((n) => ({ rustdeskId: n.rustdeskId!, endpointId: n.endpointId }));
    const online = await queryHbbsOnline(nodes.map((n) => n.rustdeskId), {
      host: this.config.get<string>('HBBS_PRESENCE_HOST') || undefined,
      port: Number(this.config.get<string>('HBBS_PRESENCE_PORT')) || undefined,
    });
    // 0.171 (§161): the same answer is the device page's and list's Transport.
    // Recorded as asked, unknown included; it changes nothing below.
    await this.remoteHealth.recordPresence(new Date(), nodes, online);
    const reachable = online
      ? nodes.filter((n) => online.has(n.rustdeskId)).map((n) => n.endpointId)
      : [];
    if (reachable.length > 0) {
      await this.prisma.endpoint.updateMany({
        where: { id: { in: reachable }, isOnline: false },
        data: { isOnline: true },
      });
    }
    const result = await this.prisma.endpoint.updateMany({
      where: {
        isOnline: true,
        id: { notIn: reachable },
        // Unknown hbbs state must not take machines offline that only hbbs
        // was keeping online: wait for the heartbeat window like before.
        lastSeenAt: { lt: cutoff },
      },
      data: { isOnline: false },
    });
    if (result.count > 0) {
      this.logger.log(`Marked ${result.count} stale endpoint(s) offline`);
    }
  }

  /**
   * 0.284 (§291, rep.availability-history): one observation of every
   * assigned, active computer's connectivity (common/connectivity.ts:
   * online, agent silent, offline), credited as one minute to that state in
   * its row for the UTC day. Called by the staleness sweep right after
   * markStaleEndpointsOffline, so it reads what the sweep just decided; no
   * scheduler of its own. `coverageMinutes` counts the minutes observed, so
   * an unobserved day (no row) or part-day is unknown, never online. An
   * observation within AVAILABILITY_MIN_GAP_MS of the row's last one (a
   * second API process, a late tick) is the same minute and is not credited
   * again, and a row never passes 1,440 minutes (0231 CHECKs it). The
   * customer is the one of the day's first observation. One statement.
   */
  async recordAvailability(now = new Date()): Promise<number> {
    const day = new Date(utcDay(now.getTime())).toISOString().slice(0, 10);
    const at = now.toISOString();
    const cutoff = new Date(now.getTime() - HEARTBEAT_STALE_MS).toISOString();
    const gap = `${AVAILABILITY_MIN_GAP_MS / 1000} seconds`;
    return this.prisma.$executeRaw`
      INSERT INTO "EndpointAvailabilityDaily" ("id", "endpointId", "tenantId", "customerId", "day", "onlineMinutes", "agentSilentMinutes", "offlineMinutes", "coverageMinutes", "firstObservedAt", "lastObservedAt")
      SELECT 'av' || md5(e."id" || ${day}), e."id", e."tenantId", e."customerId", ${day}::date,
        CASE WHEN e."isOnline" AND e."lastSeenAt" >= (${cutoff}::timestamptz AT TIME ZONE 'UTC') THEN 1 ELSE 0 END,
        CASE WHEN e."isOnline" AND (e."lastSeenAt" IS NULL OR e."lastSeenAt" < (${cutoff}::timestamptz AT TIME ZONE 'UTC')) THEN 1 ELSE 0 END,
        CASE WHEN e."isOnline" THEN 0 ELSE 1 END,
        1, (${at}::timestamptz AT TIME ZONE 'UTC'), (${at}::timestamptz AT TIME ZONE 'UTC')
      FROM "Endpoint" e
      WHERE e."tenantId" IS NOT NULL AND e."customerId" IS NOT NULL AND e."status" = 'ACTIVE'
      ON CONFLICT ("endpointId", "day") DO UPDATE SET
        "onlineMinutes" = "EndpointAvailabilityDaily"."onlineMinutes" + EXCLUDED."onlineMinutes",
        "agentSilentMinutes" = "EndpointAvailabilityDaily"."agentSilentMinutes" + EXCLUDED."agentSilentMinutes",
        "offlineMinutes" = "EndpointAvailabilityDaily"."offlineMinutes" + EXCLUDED."offlineMinutes",
        "coverageMinutes" = "EndpointAvailabilityDaily"."coverageMinutes" + 1,
        "lastObservedAt" = EXCLUDED."lastObservedAt"
      WHERE "EndpointAvailabilityDaily"."lastObservedAt" <= EXCLUDED."lastObservedAt" - ${gap}::interval
        AND "EndpointAvailabilityDaily"."coverageMinutes" < ${DAY_MINUTES}`;
  }

  async revokeClaimToken(actor: ActorContext, tokenId: string) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_REMOVE);
    const scope = this.acl.resolveScope(actor);

    const record = await this.prisma.deviceClaimToken.findFirst({
      where: { id: tokenId, ...(scope ? { customerId: scope } : {}) },
    });
    if (!record) throw new NotFoundException('Token not found');

    if (record.claimedAt) {
      throw new BadRequestException('Cannot revoke an already-claimed token');
    }

    await this.prisma.deviceClaimToken.delete({ where: { id: tokenId } });
    await this.audit.log({
      tenantId: record.tenantId, customerId: record.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_UNASSIGNED', resource: 'device_claim_token', resourceId: tokenId,
      meta: { revoked: true },
    });
    return { revoked: true };
  }
}

/**
 * A signed agent asked to "check now" (the reinstall flag, which it answers
 * with `rem0te-agent.exe update`) has done so once it reports an update check
 * newer than the dispatch. Without this the request stayed set until the
 * signed release's version equalled the portal's, which it need not ever do,
 * and the agent re-ran update every 30 minutes.
 */
function signedCheckedSince(dto: { updateChannel?: string; agentUpdateCheckedAt?: string }, dispatchedAt: Date): boolean {
  if (dto.updateChannel !== 'signed' || !dto.agentUpdateCheckedAt || !plausibleCheck(dto.agentUpdateCheckedAt)) return false;
  return new Date(dto.agentUpdateCheckedAt).getTime() > dispatchedAt.getTime();
}

/**
 * What the signed agent's `repin` writes into its last result (0.219, §214):
 * RepinMarker in tools/windows-installer/internal/agent/agent.go. Keep the two
 * the same.
 */
export const RELAY_REPIN_MARKER = 'relay re-pinned locally by ';

/**
 * A heartbeat reporting a re-pin it has not reported before: a plausible
 * update check newer than the stored one, whose result carries the marker.
 */
export function relayRepinReported(dto: { agentUpdateCheckedAt?: string; agentUpdateResult?: string }, storedCheckedAt: Date | null): boolean {
  if (!dto.agentUpdateResult || !dto.agentUpdateResult.includes(RELAY_REPIN_MARKER) || !plausibleCheck(dto.agentUpdateCheckedAt)) return false;
  return !storedCheckedAt || new Date(dto.agentUpdateCheckedAt as string).getTime() > storedCheckedAt.getTime();
}

/** A reported check time worth storing: not Go's zero time, not from the future. */
function plausibleCheck(v: string | undefined): boolean {
  if (!v) return false;
  const t = new Date(v).getTime();
  return Number.isFinite(t) && t > Date.UTC(2024, 0, 1) && t < Date.now() + 24 * 3600_000;
}
