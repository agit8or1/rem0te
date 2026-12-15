import { Body, Controller, HttpCode, HttpStatus, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { IsString, Length, MaxLength } from 'class-validator';
import { Public } from '../common/decorators/public.decorator';
import { RateLimit } from '../common/throttling';
import { ENROL_TICKET_MINUTES } from './invite-accept';
import { ENROL_COOKIE, InviteAcceptService } from './invite-accept.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/** The body of POST /auth/invite/accept. Shapes are checked again in invite-accept.ts. */
export class AcceptInviteDto {
  @IsString() @MaxLength(512) token!: string;
  // Wider than the policy, so the service answers PASSWORD_POLICY with its code.
  @IsString() @MaxLength(1024) password!: string;
}

export class InviteEnrolConfirmDto {
  @IsString() @Length(6, 6) code!: string;
}

const secure = () => process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';

/**
 * 0.166 (§157): accepting an invitation at /accept-invite. Public, because
 * the person has no session yet, and rate-limited per address.
 *
 *   POST /auth/invite/accept        token + a new password; consumes the invitation once
 *   POST /auth/invite/mfa/setup     only with the enrolment ticket an MFA-required acceptance set
 *   POST /auth/invite/mfa/confirm   the first authenticator code; signs the person in
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('auth/invite')
export class InviteAcceptController {
  constructor(private readonly invites: InviteAcceptService) {}

  @Public()
  @Post('accept')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async accept(@Body() dto: AcceptInviteDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const r = await this.invites.accept(dto.token, dto.password, req.ip ?? 'unknown', String(req.headers['user-agent'] ?? ''));
    if (r.ticket) {
      res.cookie(ENROL_COOKIE, r.ticket, {
        httpOnly: true, secure: secure(), sameSite: 'strict',
        maxAge: ENROL_TICKET_MINUTES * 60 * 1000, path: '/api/v1/auth/invite',
      });
    }
    return { success: true, data: { outcome: r.outcome, mfaEnrolment: r.mfaEnrolment } };
  }

  @Public()
  @Post('mfa/setup')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async setup(@Req() req: Request) {
    const ticket = (req.cookies as Record<string, string> | undefined)?.[ENROL_COOKIE];
    return { success: true, data: await this.invites.enrolSetup(ticket) };
  }

  @Public()
  @Post('mfa/confirm')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async confirm(@Body() dto: InviteEnrolConfirmDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const ticket = (req.cookies as Record<string, string> | undefined)?.[ENROL_COOKIE];
    const r = await this.invites.enrolConfirm(ticket, dto.code, req.ip ?? 'unknown', String(req.headers['user-agent'] ?? ''));
    res.clearCookie(ENROL_COOKIE, { path: '/api/v1/auth/invite' });
    if (r.accessToken) {
      res.cookie('access_token', r.accessToken, {
        httpOnly: true, secure: secure(), sameSite: 'strict', maxAge: 8 * 60 * 60 * 1000, path: '/',
      });
    }
    return { success: true, data: { recoveryCodes: r.recoveryCodes, signedIn: !!r.accessToken } };
  }
}
