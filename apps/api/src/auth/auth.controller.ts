import {
  Controller, Post, Get, Patch, Body, Req, Res,
  HttpCode, HttpStatus, UseGuards,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { AuthService } from './auth.service';
import { LoginDto, VerifyMfaDto, UpdateProfileDto, ChangePasswordDto } from './dto/login.dto';
import { Public } from '../common/decorators/public.decorator';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { PrismaService } from '../prisma/prisma.service';
import type { ActorContext } from '../rbac/access-control.service';
import { accessLevelLabel } from '../rbac/capabilities';
import type { JwtPayload } from './strategies/jwt.strategy';
import { RateLimit } from '../common/throttling';
import { StepUpService } from './step-up.service';
import { IsOptional, IsString, Length } from 'class-validator';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { ENROL_COOKIE } from './mfa-enrolment';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/** The first authenticator code at sign-in (0.178, §168). */
class EnrolConfirmDto {
  @IsString() @Length(6, 6) code!: string;
}

class StepUpDto {
  @IsOptional() @IsString() @Length(1, 256) password?: string;
  @IsOptional() @IsString() @Length(6, 8) totpCode?: string;
}

@NoStepUp()
@NoSignedApproval()
@ObjectScope('own-account')
@Controller('auth')
@AuthorizedInHandler('own-account')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly prisma: PrismaService,
    private readonly stepUp: StepUpService,
  ) {}

  @ObjectScope('credential')
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async login(
    @Body() dto: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const ip = req.ip ?? 'unknown';
    const userAgent = req.headers['user-agent'] ?? '';
    const result = await this.authService.login(dto, ip, userAgent);

    if (!result.requiresMfa && 'accessToken' in result && result.accessToken) {
      this.setAuthCookie(res, result.accessToken);
    } else if (result.requiresMfa && 'partialToken' in result && result.partialToken) {
      // Store partial token in httpOnly cookie so MFA page can access it without exposing to JS
      res.cookie('partial_token', result.partialToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true',
        sameSite: 'strict',
        maxAge: 10 * 60 * 1000, // 10 minutes
        path: '/',
      });
    }

    // 0.178 (§168): the enrolment token travels only in the HttpOnly cookie.
    if ('mfaEnrolment' in result && result.mfaEnrolment) {
      return { success: true, data: { requiresMfa: true, mfaEnrolled: false, mfaEnrolment: true } };
    }
    return { success: true, data: result };
  }

  /**
   * Enrolment at sign-in (0.178, §168, `sec.mfa-enrol-at-sign-in`). A
   * password sign-in in a tenant that requires multi-factor, for an account
   * with no authenticator, leaves only an enrolment token in the HttpOnly
   * cookie. These three routes are all it opens; the first verified code is
   * what issues a session.
   *
   *   GET  /auth/mfa/enrol           whether the cookie holds one (the /mfa page's choice of form)
   *   POST /auth/mfa/enrol/setup     a new secret and QR code
   *   POST /auth/mfa/enrol/confirm   the first code; the session
   */
  @ObjectScope('credential')
  @Public()
  @Get('mfa/enrol')
  @RateLimit(10)
  async enrolStatus(@Req() req: Request) {
    const token = (req.cookies as Record<string, string> | undefined)?.[ENROL_COOKIE];
    return { success: true, data: { pending: await this.authService.enrolmentPending(token) } };
  }

  @ObjectScope('credential')
  @Public()
  @Post('mfa/enrol/setup')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async enrolSetup(@Req() req: Request) {
    const token = (req.cookies as Record<string, string> | undefined)?.[ENROL_COOKIE];
    return { success: true, data: await this.authService.enrolSetup(token) };
  }

  @ObjectScope('credential')
  @Public()
  @Post('mfa/enrol/confirm')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async enrolConfirm(@Body() dto: EnrolConfirmDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const token = (req.cookies as Record<string, string> | undefined)?.[ENROL_COOKIE];
    const r = await this.authService.enrolConfirm(token, dto.code, req.ip ?? 'unknown', String(req.headers['user-agent'] ?? ''));
    res.clearCookie(ENROL_COOKIE);
    this.setAuthCookie(res, r.accessToken);
    return { success: true, data: { recoveryCodes: r.recoveryCodes, signedIn: true } };
  }

  @ObjectScope('credential')
  @Public()
  @Post('mfa/verify')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async verifyMfa(
    @Body() dto: VerifyMfaDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const ip = req.ip ?? 'unknown';
    // Prefer httpOnly cookie over body — prevents token fixation via body injection
    const cookieToken = (req.cookies as Record<string, string>)?.['partial_token'];
    const partialToken = cookieToken ?? dto.partialToken;
    if (!partialToken) {
      return { success: false, message: 'No partial token found' };
    }
    const result = await this.authService.verifyMfaAndLogin(partialToken, dto.code, ip);
    res.clearCookie('partial_token');
    this.setAuthCookie(res, result.accessToken);
    return { success: true, data: result };
  }

  @UseGuards(JwtAuthGuard)
  @UseGuards(JwtAuthGuard)
  /**
   * Who am I, and what am I allowed to do.
   *
   * The capability list is the *effective* one — a Business Owner gets the
   * full set even though their membership row stores none — so the UI has a
   * single thing to check and never has to re-derive the role rules. It is
   * for rendering only; the server re-checks everything on every request.
   */
  @ObjectScope('own-account', 'owner')
  @Get('me')
  async me(@Actor() actor: ActorContext) {
    const business = actor.businessId
      ? await this.prisma.customer.findUnique({
          where: { id: actor.businessId },
          select: { id: true, name: true, isActive: true, quickConnectEnabled: true },
        })
      : null;

    // 0.323 (§342): the sign-in name, shown where the console names the account.
    const account = await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { username: true } });

    return {
      success: true,
      data: {
        id: actor.userId,
        email: actor.email,
        username: account?.username ?? null,
        isPlatformAdmin: actor.isPlatformAdmin,
        roleType: actor.roleType,
        accessLevel: accessLevelLabel(actor),
        businessId: actor.businessId,
        business,
        capabilities: actor.capabilities,
        tenantId: actor.tenantId,
        // Multi-business context. `businessId` above is the business this
        // request acts in; these say how it got there and what else is open.
        ownBusinessId: actor.ownBusinessId ?? null,
        technician: actor.technician
          ? {
              businessId: actor.technician.businessId,
              businessName: actor.technician.businessName,
              endpointIds: actor.technician.endpointIds,
              sources: actor.technician.sources,
            }
          : null,
        assignedBusinesses: actor.assignedBusinessIds?.length
          ? await this.prisma.customer.findMany({
              where: { id: { in: actor.assignedBusinessIds } },
              select: { id: true, name: true },
              orderBy: { name: 'asc' },
            })
          : [],
        platformPermissions: actor.isPlatformAdmin ? ['technicians:manage'] : (actor.platformPermissions ?? []),
      },
    };
  }

  @UseGuards(JwtAuthGuard)
  @Get('profile')
  async profile(@CurrentUser() user: JwtPayload) {
    return { success: true, data: await this.authService.getProfile(user.sub) };
  }

  @UseGuards(JwtAuthGuard)
  @Patch('profile')
  async updateProfile(
    @CurrentUser() user: JwtPayload,
    @Body() body: UpdateProfileDto,
  ) {
    return { success: true, data: await this.authService.updateProfile(user.sub, body) };
  }

  /** The password rule that applies to the caller (0.178, §168): what the change-password form describes. */
  @UseGuards(JwtAuthGuard)
  @Get('password-policy')
  async passwordPolicy(@CurrentUser() user: JwtPayload) {
    return { success: true, data: await this.authService.passwordPolicyOf(user.sub) };
  }

  @UseGuards(JwtAuthGuard)
  @Post('change-password')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async changePassword(
    @CurrentUser() user: JwtPayload,
    @Body() body: ChangePasswordDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.authService.changePassword(user.sub, body.currentPassword, body.newPassword, user.mfaVerified === true);
    // Every other session ended with the old password; this one carries on
    // with a token minted after the revocation.
    this.setAuthCookie(res, result.accessToken);
    return { success: true, data: { success: true } };
  }

  @UseGuards(JwtAuthGuard)
  @Post('logout')
  @HttpCode(HttpStatus.OK)
  async logout(@CurrentUser() user: JwtPayload, @Res({ passthrough: true }) res: Response) {
    // Clearing the cookie alone left the token itself valid for the rest of
    // its eight hours, wherever a copy of it had got to. Sign-out ends every
    // session the account holds; there is no per-token record to end just one.
    // 0.59: an SSO sign-in is also ended at its provider (RP-initiated
    // logout): the browser follows `redirectTo` when there is one.
    const { redirectTo } = await this.authService.logout(user.sub, user.iat);
    res.clearCookie('access_token');
    // 0.186 (§176, R08): the step-up proof goes with the session (it is also
    // refused server-side, being older than the new revocation point).
    this.stepUp.clear(res);
    return { success: true, data: { redirectTo } };
  }

  /** Re-authenticate for a sensitive action. See step-up.service.ts. */
  @UseGuards(JwtAuthGuard)
  @Post('step-up')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async stepUpVerify(
    @CurrentUser() user: JwtPayload,
    @Body() dto: StepUpDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const method = await this.authService.verifyStepUp(user.sub, dto, req.ip ?? 'unknown');
    const expiresAt = this.stepUp.issue(res, user.sub, user.iat, method, user.sid);
    return { success: true, data: { expiresAt, method } };
  }

  @UseGuards(JwtAuthGuard)
  @Get('step-up')
  async stepUpStatus(@CurrentUser() user: JwtPayload, @Req() req: Request) {
    const s = this.stepUp.read(req, user.sub, user.iat);
    return { success: true, data: { active: !!s, expiresAt: s?.expiresAt ?? null, actions: this.stepUp.enabledActions(), totpRequired: await this.authService.hasTotp(user.sub) } };
  }

  private setAuthCookie(res: Response, token: string) {
    res.cookie('access_token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true',
      sameSite: 'strict',
      maxAge: 8 * 60 * 60 * 1000,
      path: '/',
    });
  }
}
