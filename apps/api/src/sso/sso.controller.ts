import {
  Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Patch, Post, Query, Req, Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { IsArray, IsIn, IsOptional, IsString, MaxLength } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { SsoError, SsoService } from './sso.service';
import { SsoSessionService } from './sso-session.service';
import { AuthService } from '../auth/auth.service';
import { Public } from '../common/decorators/public.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { RateLimit } from '../common/throttling';
import { StepUpService } from '../auth/step-up.service';
import type { ActorContext } from '../rbac/access-control.service';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import {
  SSO_STATE_COOKIE, clearSsoStateCookie, safeReturnTo, setAccessCookie, setPartialCookie, setSsoStateCookie,
} from '../auth/cookies';
import { PublicUrlService } from '../platform/public-url.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

export class ProviderDto {
  @IsOptional() @IsString() @MaxLength(80) name?: string;
  @IsOptional() @IsString() @MaxLength(500) issuer?: string;
  @IsOptional() @IsString() @MaxLength(255) clientId?: string;
  // null clears it (public client, PKCE only).
  @IsOptional() @IsString() @MaxLength(1000) clientSecret?: string | null;
  @IsOptional() @IsString() @MaxLength(500) redirectUri?: string;
  @IsOptional() @IsString() @MaxLength(500) scopes?: string;
  @IsOptional() @StrictBoolean() enabled?: boolean;
  @IsOptional() @StrictBoolean() allowProvisioning?: boolean;
  @IsOptional() @IsString() @MaxLength(64) groupsClaim?: string | null;
  // 0.59. Each is checked again in SsoService.settings().
  @IsOptional() @IsIn(['client_secret_post', 'private_key_jwt']) tokenAuth?: string;
  @IsOptional() @IsString() @MaxLength(128) bindOrgId?: string | null;
  @IsOptional() @IsString() @MaxLength(128) acrPassword?: string | null;
  @IsOptional() @IsString() @MaxLength(128) acrMfa?: string | null;
  @IsOptional() @IsString() @MaxLength(128) acrPasskey?: string | null;
  @IsOptional() @StrictBoolean() trustIdpMfa?: boolean;
  @IsOptional() @StrictBoolean() trustIdpPasskey?: boolean;
  @IsOptional() @StrictBoolean() allowPlatformAdmin?: boolean;
  @IsOptional() @IsIn(['open', 'closed']) sessionCheckFailMode?: string;
  @IsOptional() @IsString() @MaxLength(500) postLogoutRedirectUri?: string | null;
}
export class MappingDto {
  @IsString() @MaxLength(256) groupValue!: string;
  @IsString() @MaxLength(64) businessId!: string;
  @IsOptional() @IsArray() @IsString({ each: true }) capabilities?: string[];
}
class LinkDto {
  @IsOptional() @IsString() @MaxLength(300) returnTo?: string;
}
class StepUpStartDto {
  @IsOptional() @IsString() @MaxLength(64) providerId?: string;
  @IsOptional() @StrictBoolean() phishingResistant?: boolean;
  @IsOptional() @IsString() @MaxLength(300) returnTo?: string;
}

/** Provider configuration. Platform Admin only; every change needs step-up. */
@StepUp('sso.configure')
@NoSignedApproval()
@ObjectScope('platform')
@Controller('sso/providers')
@AuthorizedInHandler('service')
export class SsoAdminController {
  constructor(private readonly svc: SsoService, private readonly stepUp: StepUpService) {}

  @NoStepUp()
  @Get()
  async list(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.listProviders(actor) };
  }

  @Post()
  async create(@Actor() actor: ActorContext, @Body() dto: ProviderDto, @Req() req: Request) {
    await this.svc.listProviders(actor); // admin check before step-up
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.createProvider(actor, dto) };
  }

  @Patch(':id')
  async update(@Actor() actor: ActorContext, @Param('id') id: string, @Body() dto: ProviderDto, @Req() req: Request) {
    await this.svc.listProviders(actor);
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.updateProvider(actor, id, dto) };
  }

  @Delete(':id')
  async remove(@Actor() actor: ActorContext, @Param('id') id: string, @Req() req: Request) {
    await this.svc.listProviders(actor);
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.deleteProvider(actor, id) };
  }

  /** 0.59: generate or replace the private_key_jwt key. The private half never leaves the server. */
  @Post(':id/client-key')
  async clientKey(@Actor() actor: ActorContext, @Param('id') id: string, @Req() req: Request) {
    await this.svc.listProviders(actor);
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.generateClientKey(actor, id) };
  }

  @NoStepUp()
  @Post(':id/test')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async test(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.testProvider(actor, id) };
  }

  @Post(':id/mappings')
  async addMapping(@Actor() actor: ActorContext, @Param('id') id: string, @Body() dto: MappingDto, @Req() req: Request) {
    await this.svc.listProviders(actor);
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.addMapping(actor, id, dto) };
  }

  @Delete(':id/mappings/:mappingId')
  async removeMapping(@Actor() actor: ActorContext, @Param('id') id: string, @Param('mappingId') mappingId: string, @Req() req: Request) {
    await this.svc.listProviders(actor);
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.removeMapping(actor, id, mappingId) };
  }
}

/** The browser side of sign-in, and a user's own linked identities. */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('own-account')
@Controller('auth/sso')
@AuthorizedInHandler('own-account')
export class SsoAuthController {
  constructor(
    private readonly svc: SsoService,
    private readonly stepUp: StepUpService,
    private readonly urls: PublicUrlService,
    private readonly sessions: SsoSessionService,
    private readonly auth: AuthService,
  ) {}

  private web(path: string) {
    return `${this.urls.web()}${path}`;
  }

  @ObjectScope('none')
  @Public()
  @Get('providers')
  @RateLimit(30)
  async providers() {
    return { success: true, data: await this.svc.enabledProviders() };
  }

  @ObjectScope('credential')
  @Public()
  @Get(':id/start')
  @RateLimit(20)
  async start(@Param('id') id: string, @Query('returnTo') returnTo: string | undefined, @Res() res: Response) {
    try {
      const { url, state } = await this.svc.start(id, 'LOGIN', { returnTo });
      setSsoStateCookie(res, state);
      return res.redirect(302, url);
    } catch {
      return res.redirect(302, this.web('/login?sso_error=unavailable'));
    }
  }

  @ObjectScope('credential')
  @Public()
  @Get('callback')
  @RateLimit(20)
  async callback(@Query() query: Record<string, string>, @Req() req: Request, @Res() res: Response) {
    const cookieState = (req.cookies as Record<string, string> | undefined)?.[SSO_STATE_COOKIE];
    clearSsoStateCookie(res);
    try {
      const out = await this.svc.callback(query, cookieState, req.ip ?? 'unknown', req.headers['user-agent'] ?? '');
      if (out.kind === 'linked') return res.redirect(302, this.web(`${safeReturnTo(out.returnTo)}${out.returnTo.includes('?') ? '&' : '?'}sso=linked`));
      if (out.kind === 'step_up') {
        // 0.59: the step-up cookie, bound to the user and the session the
        // round trip was started from (the session cookie is SameSite=strict
        // and is not sent on the provider's redirect back).
        this.stepUp.issue(res, out.userId, out.sessionIat, out.method, out.sessionSid);
        const to = safeReturnTo(out.returnTo);
        return res.redirect(302, this.web(`${to}${to.includes('?') ? '&' : '?'}sso_step_up=ok`));
      }
      const r = out.result;
      if (r.requiresMfa && 'partialToken' in r && r.partialToken) {
        setPartialCookie(res, r.partialToken);
        return res.redirect(302, this.web('/mfa'));
      }
      if ('accessToken' in r && r.accessToken) {
        setAccessCookie(res, r.accessToken);
        return res.redirect(302, this.web(safeReturnTo(out.returnTo)));
      }
      return res.redirect(302, this.web('/login?sso_error=account'));
    } catch (e) {
      const code = e instanceof SsoError ? e.code : 'failed';
      if (e instanceof SsoError && e.stepUpReturnTo) {
        const to = safeReturnTo(e.stepUpReturnTo);
        return res.redirect(302, this.web(`${to}${to.includes('?') ? '&' : '?'}sso_step_up_error=${encodeURIComponent(code)}`));
      }
      const page = e instanceof SsoError && e.linkFlow ? '/account' : '/login';
      return res.redirect(302, this.web(`${page}?sso_error=${encodeURIComponent(code)}`));
    }
  }

  /** Start linking a provider identity to the signed-in account. */
  @StepUp('sso.configure')
  @Post(':id/link')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async link(
    @CurrentUser() user: JwtPayload, @Param('id') id: string, @Body() dto: LinkDto,
    @Req() req: Request, @Res({ passthrough: true }) res: Response,
  ) {
    await this.stepUp.assert(req, 'sso.configure');
    const { url, state } = await this.svc.start(id, 'LINK', { userId: user.sub, returnTo: dto.returnTo ?? '/account' });
    setSsoStateCookie(res, state);
    return { success: true, data: { url } };
  }

  /**
   * 0.59: confirm it is you through a linked provider (max_age=0 and the
   * level's acr_values). The callback issues the step-up cookie as `sso-mfa`
   * or `sso-passkey`. For accounts with no password, the only way to step up.
   */
  @Get('step-up')
  async stepUpOptions(@CurrentUser() user: JwtPayload) {
    return { success: true, data: await this.svc.stepUpOptions(user.sub) };
  }

  @Post('step-up')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async stepUpStart(@CurrentUser() user: JwtPayload, @Body() dto: StepUpStartDto, @Res({ passthrough: true }) res: Response) {
    const { url, state } = await this.svc.startStepUp(user.sub, user.iat, user.sid, dto);
    setSsoStateCookie(res, state);
    return { success: true, data: { url } };
  }

  /**
   * 0.59: OpenID Connect Back-Channel Logout 1.0. The provider POSTs a
   * logout_token (form-encoded). 200 when it verified, 400 otherwise; the
   * reason is never sent back.
   */
  @ObjectScope('credential')
  @Public()
  @Post('backchannel-logout')
  @RateLimit(60)
  async backchannel(@Body() body: Record<string, unknown>, @Req() req: Request, @Res() res: Response) {
    const r = await this.sessions.backchannelLogout(body?.logout_token, req.ip ?? 'unknown');
    res.setHeader('Cache-Control', 'no-store');
    if (r.ok) return res.status(200).json({});
    return res.status(400).json({ error: 'invalid_request' });
  }

  /** 0.59: the public half of the provider's private_key_jwt key, for the provider to fetch. */
  @ObjectScope('none')
  @Public()
  @Get(':id/jwks.json')
  @RateLimit(30)
  async jwks(@Param('id') id: string) {
    return this.svc.publicJwks(id);
  }

  /** 0.59: the sign-in mode that governs the signed-in account. */
  @Get('mode')
  async mode(@CurrentUser() user: JwtPayload) {
    return { success: true, data: await this.auth.ssoModeFor(user.sub) };
  }

  @Get('identities')
  async identities(@CurrentUser() user: JwtPayload) {
    return { success: true, data: await this.svc.myIdentities(user.sub) };
  }

  @StepUp('sso.configure')
  @Delete('identities/:id')
  async unlink(@CurrentUser() user: JwtPayload, @Param('id') id: string, @Req() req: Request) {
    await this.stepUp.assert(req, 'sso.configure');
    return { success: true, data: await this.svc.unlink(user.sub, id, req.ip) };
  }
}
