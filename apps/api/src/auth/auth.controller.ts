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

class StepUpDto {
  @IsOptional() @IsString() @Length(1, 256) password?: string;
  @IsOptional() @IsString() @Length(6, 8) totpCode?: string;
}

@Controller('auth')
@AuthorizedInHandler('own-account')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly prisma: PrismaService,
    private readonly stepUp: StepUpService,
  ) {}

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

    return { success: true, data: result };
  }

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
  @Get('me')
  async me(@Actor() actor: ActorContext) {
    const business = actor.businessId
      ? await this.prisma.customer.findUnique({
          where: { id: actor.businessId },
          select: { id: true, name: true, isActive: true, quickConnectEnabled: true },
        })
      : null;

    return {
      success: true,
      data: {
        id: actor.userId,
        email: actor.email,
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
    const expiresAt = this.stepUp.issue(res, user.sub, user.iat, method);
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
