import {
  Body, Controller, Get, Param, Post, Query, Req, UseGuards, UseInterceptors,
  BadRequestException, HttpCode, HttpStatus, UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';

import { ApiKeyAuthGuard } from '../apikeys/apikey-auth.guard';
import { RequireScopes } from '../apikeys/require-scopes.decorator';
import { IdentityOnly } from '../apikeys/identity-only.decorator';
import { MachineContextInterceptor } from '../apikeys/machine-context.interceptor';
import type { MachinePrincipal } from '../apikeys/machine-principal';
import { Public } from '../common/decorators/public.decorator';
import { BusinessesService } from '../businesses/businesses.service';
import { EndpointsService } from '../endpoints/endpoints.service';
import { EnrollmentService } from '../enrollment/enrollment.service';
import { buildActorContext, type ActorContext } from '../rbac/access-control.service';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import { RateLimit, ThrottleByApiKey } from '../common/throttling';
import { ApiCreateCompanyDto, ApiInviteUserDto, ApiMintEnrollmentDto, ApiRemediationRequestDto } from './dto';
import { COMPUTERS_PAGE } from './openapi-meta';
import { PublicUrlService } from '../platform/public-url.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { installOptionsSuffix } from '../public/posix-verified-command';
import { SecurityReadService } from './security-read.service';
import { SecurityRequestsService } from './security-requests.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { InventorySnapshotsService } from '../inventory/inventory-snapshots.service';
import { parseComputersCursor } from './computers-cursor';
import { EndpointStatus } from '@prisma/client';
import { queryEnum, queryLimit, queryPage } from '../common/query-params';

// ── Public API v1 ────────────────────────────────────────────────────────────

// @Public() bypasses the global JwtAuthGuard so the controller-level
// ApiKeyAuthGuard is the only auth gate. The class-level PermissionsGuard
// (also global) sees no @RequirePermissions() decorator and permits.
//
// 0.161 (§152): the caller is a machine principal, the key itself, never its
// creator; every handler declares @RequireScopes or the reviewed
// @IdentityOnly (whoami only), and an undeclared one is refused by the guard
// and stops the API from starting (ApiKeyRouteInventory). Every handler runs
// inside the machine context, so assertFresh refuses it and every audit row
// it writes names the key.
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@UseInterceptors(MachineContextInterceptor)
@Controller('pub/v1')
@Public()
@UseGuards(ApiKeyAuthGuard)
@RateLimit(300)
// 0.121: counted per API key, not per client address (KeyAwareThrottlerGuard).
@ThrottleByApiKey()
export class PublicApiController {
  constructor(
    private readonly businesses: BusinessesService,
    private readonly endpoints: EndpointsService,
    private readonly enrollment: EnrollmentService,
    private readonly urls: PublicUrlService,
    private readonly security: SecurityReadService,
    private readonly securityRequests: SecurityRequestsService,
    // 0.212 (§207): the verified Linux and macOS command (reads the published
    // signed release and the relay, as GET /public/install/posix/info does).
    private readonly updateTrust: UpdateTrustService,
    // 0.285 (§292): inventory snapshots, read through the service the console uses.
    private readonly snapshots: InventorySnapshotsService,
    // No direct Prisma access on purpose — every read and write goes through
    // the same services the web app uses, so the same business-isolation and
    // audit behaviour applies to API-key callers.
  ) {}

  /**
   * The key's ActorContext: a machine principal (0.161, §152) pinned to the
   * key's business, with only the capabilities its scopes give. Every scope
   * check downstream confines it to that business.
   */
  private actor(req: Request): ActorContext {
    const user = (req as unknown as { user?: JwtPayload }).user;
    if (!user?.businessId || !user.machine) {
      throw new UnauthorizedException('This API key is not bound to a business. Re-issue it.');
    }
    return buildActorContext(user, req.ip, req.headers['user-agent']);
  }

  private apiKeyMeta(req: Request) {
    const m = (req as unknown as { user?: { machine?: MachinePrincipal } }).user?.machine;
    return { apiKeyId: m?.keyId, scopes: m ? [...m.scopes] : undefined };
  }

  /** The key's record id, for a write's audit row (0.149). ApiKeyAuthGuard always sets it. */
  private apiKeyId(req: Request): string {
    const id = this.apiKeyMeta(req).apiKeyId;
    if (!id) throw new UnauthorizedException('API key invalid, revoked, or expired');
    return id;
  }

  // ── System ────────────────────────────────────────────────────────────────
  // The one reviewed identity-only route (route-policy.ts IDENTITY_ONLY_ROUTES).
  @ObjectScope('owner')
  @Get('whoami')
  @IdentityOnly('Answers only the key\'s own id, business and scopes; reads and writes nothing else.')
  async whoami(@Req() req: Request) {
    const actor = this.actor(req);
    return {
      success: true,
      kind: 'apikey',
      businessId: actor.businessId,
      ...this.apiKeyMeta(req),
      timestamp: new Date().toISOString(),
    };
  }

  // ── Businesses ────────────────────────────────────────────────────────────
  // `companies` remains the public path for compatibility with integrations
  // built against v0.6; `businesses` is the current name for the same thing.

  @Get(['businesses', 'companies'])
  @RequireScopes('companies:read')
  async listBusinesses(@Req() req: Request, @Query('search') search?: string) {
    return { success: true, data: await this.businesses.findAll(this.actor(req), search) };
  }

  @ObjectScope('customer', 'filtered')
  @Get(['businesses/:id', 'companies/:id'])
  @RequireScopes('companies:read')
  async getBusiness(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: await this.businesses.findOne(this.actor(req), id) };
  }

  // Creating a business is a platform-operator action; BusinessesService
  // asserts Platform Admin, which an API key never is. Kept so the route
  // returns a clear 403 instead of a 404.
  @ObjectScope('platform')
  @Post(['businesses', 'companies'])
  @RequireScopes('companies:write')
  @HttpCode(HttpStatus.CREATED)
  async createBusiness(@Req() req: Request, @Body() dto: ApiCreateCompanyDto) {
    return { success: true, data: await this.businesses.create(this.actor(req), dto) };
  }

  // ── Users ─────────────────────────────────────────────────────────────────
  @ObjectScope('customer')
  @Get('users')
  @RequireScopes('users:read')
  async listUsers(@Req() req: Request) {
    const actor = this.actor(req);
    return { success: true, data: await this.businesses.listUsers(actor, actor.businessId!) };
  }

  // 0.161 (§152, the owner's decision of 2026-12-09): a key adds Business
  // Users only, with at most the Business User defaults. The invitation goes
  // by email to the person; no invite token is ever returned to the key.
  @ObjectScope('customer', 'filtered')
  @Post('users/invite')
  @RequireScopes('users:write')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async inviteUser(@Req() req: Request, @Body() dto: ApiInviteUserDto) {
    return { success: true, data: await this.businesses.inviteForApiKey(this.actor(req), dto) };
  }

  // ── Computers ────────────────────────────────────────────────────────────
  // 0.279 (§286): the inventory-state, retirement and billing-exclusion facts
  // are console-only in this release. Path A's reconciliation fields are
  // proposed (P30) and come with R3's versioned shape; until then the public
  // computer view is exactly what it was.
  //
  // 0.285 (§292, P30's paging; dm.inventory-reconciliation-api): with `cursor`
  // (empty to start) or `updated_since`, the list is paged by id, stable
  // under concurrent change, and answers {endpoints, nextCursor, limit, asOf}.
  // Without them it is the old `page` paging, ordered by last change, which
  // can skip or repeat a computer while heartbeats arrive (documented as
  // unstable; kept for clients built on it). The view is the same either
  // way; the inventory facts stay out of it (§286, §290).
  @Get('computers')
  @RequireScopes('computers:read')
  async listComputers(@Req() req: Request, @Query() q: Record<string, string>) {
    const cur = parseComputersCursor({ cursor: q.cursor, updated_since: q.updated_since, page: q.page, limit: q.limit });
    if (cur) {
      const page = await this.endpoints.findAllByCursor(this.actor(req), {
        search: q.search, status: queryEnum(q.status, Object.values(EndpointStatus), 'status'), platform: q.platform, cursor: cur.cursor, updatedSince: cur.updatedSince, limit: cur.limit,
      });
      return { success: true, data: { ...page, endpoints: page.endpoints.map(withoutInventoryFacts) } };
    }
    const out = await this.endpoints.findAll(this.actor(req), {
        // 0.325.3 (§350): strict status and paging; a malformed value is a 400, not a 500 or a silent default.
        search: q.search, status: queryEnum(q.status, Object.values(EndpointStatus), 'status'), platform: q.platform,
        page: queryPage(q.page),
        limit: queryLimit(q.limit, COMPUTERS_PAGE.defaultLimit, COMPUTERS_PAGE.maxLimit),
    });
    return { success: true, data: { ...out, endpoints: out.endpoints.map(withoutInventoryFacts) } };
  }

  @ObjectScope('endpoint', 'filtered')
  @Get('computers/:id')
  @RequireScopes('computers:read')
  async getComputer(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: withoutInventoryFacts(await this.endpoints.findOne(this.actor(req), id)) };
  }

  // ── Inventory snapshots (0.285, §292, dm.inventory-reconciliation-api) ──
  // Read only, computers:read, the key's own business. Every computer of the
  // business at a moment (daily at 00:00 UTC, and any taken in the console),
  // retired ones listed with their reason, with counts and a digest over the
  // members a reader can re-compute. Facts, not a billing verdict.
  @ObjectScope('owner')
  @Get('inventory/snapshots')
  @RequireScopes('computers:read')
  async inventorySnapshots(@Req() req: Request, @Query() q: Record<string, unknown>) {
    const p = { from: q.from, to: q.to, cursor: q.cursor, limit: q.limit };
    return { success: true, data: await this.snapshots.list(this.actor(req), q, p, { publicApi: true }) };
  }

  @ObjectScope('owner')
  @Get('inventory/snapshots/:id')
  @RequireScopes('computers:read')
  async inventorySnapshot(@Req() req: Request, @Param('id') id: string, @Query() q: Record<string, unknown>) {
    const p = { cursor: q.cursor, limit: q.limit };
    return { success: true, data: await this.snapshots.read(this.actor(req), id, q, p) };
  }

  // ── Managed enrollment ───────────────────────────────────────────────────
  @ObjectScope('endpoint', 'filtered')
  @Post('enrollment/tokens')
  @RequireScopes('enrollment:write')
  @HttpCode(HttpStatus.CREATED)
  async mintEnrollment(@Req() req: Request, @Body() dto: ApiMintEnrollmentDto) {
    const actor = this.actor(req);
    // 0.300 (linux.headless-add-device-option): the Linux installer's options
    // (§258), refused for any other platform before a token is minted. 0.313
    // (macos.worker-add-device-option): `worker` is also the macOS
    // installer's (§314); `headless` stays Linux only. The code is unchanged.
    const options = [...(dto.headless === true ? ['--headless'] : []), ...(dto.worker === true ? ['--worker'] : [])];
    const opts = dto.platform === 'linux' || dto.platform === 'macos' ? installOptionsSuffix(dto.platform, options) : options.length ? null : '';
    if (opts === null) throw new BadRequestException({ code: 'LINUX_ONLY_OPTION', message: '`headless` is an option of the Linux installer, and `worker` of the Linux and macOS installers: set `platform` to linux (or to macos for `worker` alone).' });
    // An API key never steps up (0.161, §152): it mints by its
    // enrollment:write scope, which a person granted when creating the key.
    // See EnrollmentService.createClaimToken.
    const record = await this.enrollment.createClaimToken(
      actor,
      {
        businessId: dto.businessId,
        accessMode: (dto.accessMode ?? 'ASSIGNED_USERS') as never,
        assignedUserIds: dto.assignedUserIds ?? [],
        description: dto.description,
      },
      { via: 'api-key' },
    );
    const platform = dto.platform ?? 'windows';
    const base = this.urls.apiConfigured() || `${req.protocol}://${req.get('host')}`;
    const paths: Record<string, { path: string; cmd: string }> = {
      windows: { path: `/api/v1/public/install/win/${record.token}`, cmd: `irm ${base}/api/v1/public/install/win/${record.token} | iex` },
      linux:   { path: `/api/v1/public/install/linux/${record.token}`, cmd: `curl -fsSL ${base}/api/v1/public/install/linux/${record.token} | sudo bash${opts ? ` -s --${opts}` : ''}` },
      macos:   { path: `/api/v1/public/install/mac/${record.token}`,   cmd: `curl -fsSL ${base}/api/v1/public/install/mac/${record.token} | sudo bash${opts ? ` -s --${opts}` : ''}` },
    };
    const p = paths[platform];
    // 0.212 (sec.posix-verified-everywhere, §207), additive: `verifiedCommand`
    // is the Linux or macOS command that checks the release signature (null
    // for Windows, or when this server publishes no verified install), and
    // `commandVerified` says whether `command` is that command. In
    // signed_only with the verified command available, `command` is the
    // verified one — the unverified one-liner is not offered there, as in
    // the console. `url` is unchanged (the plain script's address).
    const posix = platform === 'linux' || platform === 'macos'
      ? await this.updateTrust.posixCommandFor(base, platform, record.token, options)
      : { verifiedCommand: null, legacyOffered: true };
    const command = !posix.legacyOffered && posix.verifiedCommand ? posix.verifiedCommand : p.cmd;
    return {
      success: true,
      data: {
        id: record.id,
        token: record.token,   // raw — one-time
        expiresAt: record.expiresAt,
        install: { platform, url: `${base}${p.path}`, command, commandVerified: command === posix.verifiedCommand, verifiedCommand: posix.verifiedCommand },
      },
    };
  }

  @Get('enrollment/tokens')
  @RequireScopes('enrollment:write')
  async listEnrollment(@Req() req: Request) {
    return { success: true, data: await this.enrollment.listClaimTokens(this.actor(req)) };
  }

  // ── Security (0.130, in.security-api, §122) ──────────────────────────────
  // Read only: every route is a GET under security:read, bounded by the
  // Security & Compliance Center's own scope() (the key's business, then the
  // devices it may see), paged by an opaque cursor with a capped limit. The
  // object each handler builds is the whole list of parameters it takes;
  // anything else is a 400 (UNKNOWN_PARAMETER).

  @Get('security/findings')
  @RequireScopes('security:read')
  async securityFindings(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince, status: q.status, severity: q.severity, category: q.category, controlId: q.controlId, deviceId: q.deviceId };
    return { success: true, data: await this.security.findings(this.actor(req), q, p) };
  }

  @Get('security/devices/:id/findings')
  @RequireScopes('security:read')
  async securityDeviceFindings(@Req() req: Request, @Param('id') id: string, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince, status: q.status, severity: q.severity, category: q.category, controlId: q.controlId };
    return { success: true, data: await this.security.findings(this.actor(req), q, p, id) };
  }

  @Get('security/scores')
  @RequireScopes('security:read')
  async securityScores(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince, deviceId: q.deviceId };
    return { success: true, data: await this.security.scores(this.actor(req), q, p) };
  }

  @Get('security/devices/:id/scores')
  @RequireScopes('security:read')
  async securityScoreHistory(@Req() req: Request, @Param('id') id: string, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince };
    return { success: true, data: await this.security.scoreHistory(this.actor(req), id, q, p) };
  }

  @Get('security/customers')
  @RequireScopes('security:read')
  async securityCustomers(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit };
    return { success: true, data: await this.security.customers(this.actor(req), q, p) };
  }

  @Get('security/exceptions')
  @RequireScopes('security:read')
  async securityExceptions(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince, state: q.state, controlId: q.controlId, deviceId: q.deviceId };
    return { success: true, data: await this.security.exceptionList(this.actor(req), q, p) };
  }

  @Get('security/vulnerabilities')
  @RequireScopes('security:read')
  async securityVulnerabilities(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, kev: q.kev };
    return { success: true, data: await this.security.vulnerabilities(this.actor(req), q, p) };
  }

  @Get('security/vulnerabilities/devices')
  @RequireScopes('security:read')
  async securityVulnerableDevices(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince, state: q.state, deviceId: q.deviceId };
    return { success: true, data: await this.security.vulnerableDevices(this.actor(req), q, p) };
  }

  @Get('security/policies')
  @RequireScopes('security:read')
  async securityPolicies(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, updatedSince: q.updatedSince };
    return { success: true, data: await this.security.policies(this.actor(req), q, p) };
  }

  @Get('security/compliance')
  @RequireScopes('security:read')
  async securityCompliance(@Req() req: Request, @Query() q: Record<string, string>) {
    const p = { cursor: q.cursor, limit: q.limit, deviceId: q.deviceId };
    return { success: true, data: await this.security.compliance(this.actor(req), q, p) };
  }

  // ── Security requests (0.149, sec.api-reassess, sec.api-remediation-request, §141) ──
  // The only two security routes that are not reads, each under its own
  // scope and its own tight per-key budget. A PSA asks; Rem0te decides.
  // Neither creates a plan, asks the approval signer or adds an exec path:
  // re-checking queues the read-only security catalog keys the daily
  // schedule already runs, and a remediation request is a record a person
  // with security:configure may act on through the existing flows.

  @Post('security/devices/:id/reassess')
  @RequireScopes('security:reassess')
  @HttpCode(HttpStatus.ACCEPTED)
  @RateLimit(6)
  async securityReassess(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: await this.securityRequests.reassess(this.actor(req), id, this.apiKeyId(req)) };
  }

  @Post('security/findings/:id/remediation-requests')
  @RequireScopes('security:remediation:request')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(30)
  async securityRemediationRequest(@Req() req: Request, @Param('id') id: string, @Body() dto: ApiRemediationRequestDto) {
    return { success: true, data: await this.securityRequests.requestRemediation(this.actor(req), id, dto, this.apiKeyId(req)) };
  }

  // 0.153 (sec.remediation-request-act, §145): the key that may ask for a fix
  // reads one back, with what became of it (open, dismissed, resolved). A
  // read under the class's per-key budget: it changes nothing.
  @Get('security/remediation-requests/:id')
  @RequireScopes('security:remediation:request')
  async securityRemediationRequestRead(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: await this.securityRequests.readRemediation(this.actor(req), id) };
  }
}

/** 0.279 (§286): the console-only fields, left out of the public computer view (see listComputers). */
export const INVENTORY_FACT_KEYS = ['retiredAt', 'retiredReason', 'billingExclusion', 'billingExclusionNote', 'billingExclusionAt', 'inventoryState', 'inventoryStaleDays'] as const;
function withoutInventoryFacts<T extends object>(row: T): T {
  const out = { ...row } as Record<string, unknown>;
  for (const k of INVENTORY_FACT_KEYS) delete out[k];
  return out as T;
}
