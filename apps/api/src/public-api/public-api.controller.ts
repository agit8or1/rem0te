import {
  Body, Controller, Get, Param, Post, Query, Req, UseGuards,
  HttpCode, HttpStatus, UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';

import { ApiKeyAuthGuard } from '../apikeys/apikey-auth.guard';
import { RequireScopes } from '../apikeys/require-scopes.decorator';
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
import { SecurityReadService } from './security-read.service';
import { SecurityRequestsService } from './security-requests.service';

// ── Public API v1 ────────────────────────────────────────────────────────────

// @Public() bypasses the global JwtAuthGuard so the controller-level
// ApiKeyAuthGuard is the only auth gate. The class-level PermissionsGuard
// (also global) sees no @RequirePermissions() decorator and permits.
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
    // No direct Prisma access on purpose — every read and write goes through
    // the same services the web app uses, so the same business-isolation and
    // audit behaviour applies to API-key callers.
  ) {}

  /**
   * Build the same ActorContext an interactive request would produce. The
   * ApiKeyAuthGuard already pinned `businessId` to the key's business, so
   * every scope check downstream confines the key to it.
   */
  private actor(req: Request): ActorContext {
    const user = (req as unknown as { user?: JwtPayload }).user;
    if (!user?.businessId) {
      throw new UnauthorizedException('This API key is not bound to a business. Re-issue it.');
    }
    return buildActorContext(user, req.ip, req.headers['user-agent']);
  }

  private apiKeyMeta(req: Request) {
    const u = (req as unknown as { user?: { apiKeyId?: string; apiScopes?: string[] } }).user;
    return { apiKeyId: u?.apiKeyId, scopes: u?.apiScopes };
  }

  /** The key's record id, for a write's audit row (0.149). ApiKeyAuthGuard always sets it. */
  private apiKeyId(req: Request): string {
    const id = this.apiKeyMeta(req).apiKeyId;
    if (!id) throw new UnauthorizedException('API key invalid, revoked, or expired');
    return id;
  }

  // ── System ────────────────────────────────────────────────────────────────
  @Get('whoami')
  async whoami(@Req() req: Request) {
    const actor = this.actor(req);
    return {
      success: true,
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

  @Get(['businesses/:id', 'companies/:id'])
  @RequireScopes('companies:read')
  async getBusiness(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: await this.businesses.findOne(this.actor(req), id) };
  }

  // Creating a business is a platform-operator action; BusinessesService
  // asserts Platform Admin, which an API key never is. Kept so the route
  // returns a clear 403 instead of a 404.
  @Post(['businesses', 'companies'])
  @RequireScopes('companies:write')
  @HttpCode(HttpStatus.CREATED)
  async createBusiness(@Req() req: Request, @Body() dto: ApiCreateCompanyDto) {
    return { success: true, data: await this.businesses.create(this.actor(req), dto) };
  }

  // ── Users ─────────────────────────────────────────────────────────────────
  @Get('users')
  @RequireScopes('users:read')
  async listUsers(@Req() req: Request) {
    const actor = this.actor(req);
    return { success: true, data: await this.businesses.listUsers(actor, actor.businessId!) };
  }

  @Post('users/invite')
  @RequireScopes('users:write')
  @HttpCode(HttpStatus.CREATED)
  async inviteUser(@Req() req: Request, @Body() dto: ApiInviteUserDto) {
    const actor = this.actor(req);
    const data = await this.businesses.addUser(actor, actor.businessId!, dto);
    return { success: true, data };
  }

  // ── Computers ────────────────────────────────────────────────────────────
  @Get('computers')
  @RequireScopes('computers:read')
  async listComputers(@Req() req: Request, @Query() q: Record<string, string>) {
    return {
      success: true,
      data: await this.endpoints.findAll(this.actor(req), {
        search: q.search, status: q.status, platform: q.platform,
        page: q.page ? parseInt(q.page, 10) : 1,
        limit: q.limit
          ? Math.min(parseInt(q.limit, 10) || COMPUTERS_PAGE.defaultLimit, COMPUTERS_PAGE.maxLimit)
          : COMPUTERS_PAGE.defaultLimit,
      }),
    };
  }

  @Get('computers/:id')
  @RequireScopes('computers:read')
  async getComputer(@Req() req: Request, @Param('id') id: string) {
    return { success: true, data: await this.endpoints.findOne(this.actor(req), id) };
  }

  // ── Managed enrollment ───────────────────────────────────────────────────
  @Post('enrollment/tokens')
  @RequireScopes('enrollment:write')
  @HttpCode(HttpStatus.CREATED)
  async mintEnrollment(@Req() req: Request, @Body() dto: ApiMintEnrollmentDto) {
    const actor = this.actor(req);
    // An API key cannot step up, and keeps the ability (0.33): the key is the
    // second proof, and minting a key with enrollment:write needs a fresh
    // re-authentication. See EnrollmentService.createClaimToken.
    const record = await this.enrollment.createClaimToken(
      actor,
      {
        businessId: dto.businessId,
        accessMode: (dto.accessMode ?? 'ASSIGNED_USERS') as never,
        assignedUserIds: dto.assignedUserIds ?? [],
        description: dto.description,
      },
      { via: 'api-key', apiKeyId: this.apiKeyMeta(req).apiKeyId },
    );
    const platform = dto.platform ?? 'windows';
    const base = this.urls.apiConfigured() || `${req.protocol}://${req.get('host')}`;
    const paths: Record<string, { path: string; cmd: string }> = {
      windows: { path: `/api/v1/public/install/win/${record.token}`, cmd: `irm ${base}/api/v1/public/install/win/${record.token} | iex` },
      linux:   { path: `/api/v1/public/install/linux/${record.token}`, cmd: `curl -fsSL ${base}/api/v1/public/install/linux/${record.token} | sudo bash` },
      macos:   { path: `/api/v1/public/install/mac/${record.token}`,   cmd: `curl -fsSL ${base}/api/v1/public/install/mac/${record.token} | sudo bash` },
    };
    const p = paths[platform];
    return {
      success: true,
      data: {
        id: record.id,
        token: record.token,   // raw — one-time
        expiresAt: record.expiresAt,
        install: { platform, url: `${base}${p.path}`, command: p.cmd },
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
