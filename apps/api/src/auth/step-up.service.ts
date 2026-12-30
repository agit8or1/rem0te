import { ForbiddenException, Global, Injectable, Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHmac, timingSafeEqual } from 'crypto';
import type { Request, Response } from 'express';
import { PrismaService } from '../prisma/prisma.service';
import { confirmRequired } from '../security-controls/review';
import type { StepUpKey } from '../security-controls/confirm-catalog';
import { isMachine } from '../apikeys/machine-principal';
import { currentMachine, refuseMachine } from '../common/machine-context';
import { isRevoked } from './session-revocation';
import { purposeKey } from '../common/purpose-keys';

/**
 * Step-up authentication: a recent re-authentication, on top of a valid
 * session, for the actions where a stolen or unattended session would do the
 * most harm.
 *
 * Vocabulary — keys in the confirm catalog (security-controls/confirm-catalog.ts);
 * 0.49 replaced the 0.20 enabled-actions column with the ConfirmPolicy rows:
 *   credential.reveal    revealing a computer's stored RustDesk password
 *   permissions.change   changing a business user's capabilities or role
 *   technicians.manage   technician assignments, groups, platform permissions
 *   sso.configure        OIDC provider configuration and account linking
 *   passkey.manage       adding or removing a passkey (always asks)
 *   platform.configure   changing the server's public address
 *   connect.pair         Agit8or Connect pairing and approval (0.271)
 *   connect.killswitch.release  releasing the Agit8or Connect kill switch (0.297)
 *
 * The proof is a short-lived HMAC token in an httpOnly, SameSite=strict cookie,
 * bound to the user and to the session it was earned in (the access token's
 * `iat` and, from 0.186, its random `sid`), minted by POST /auth/step-up after a password, TOTP code or passkey
 * check. It is not a session: it grants nothing alone, and every route still
 * runs its normal authorization first.
 *
 * Refused step-ups answer 403 with code STEP_UP_REQUIRED so the UI can prompt
 * and retry instead of showing a dead end.
 */
export const STEP_UP_ACTIONS = [
  'credential.reveal',
  'permissions.change',
  'technicians.manage',
  'sso.configure',
  'passkey.manage',
  'platform.configure',
  // 0.297 (§304): releasing the Agit8or Connect kill switch (asks by default; engaging never asks).
  'connect.killswitch.release',
  'connect.pair',
] as const satisfies readonly StepUpKey[];
export type StepUpAction = (typeof STEP_UP_ACTIONS)[number];

export const STEP_UP_COOKIE = 'step_up';
export const STEP_UP_TTL_MS = 10 * 60_000;

/** 0.186 (§176, R08): the proof's version. A proof of any other shape is refused. */
export const STEP_UP_PROOF_VERSION = 2;
/** A proof stamped further in the future than this is refused (clock skew). */
const ISSUE_SKEW_MS = 60_000;

/** The session a request runs in, as JwtStrategy resolved it this request. */
interface SessionUser {
  sub?: string;
  iat?: number;
  sid?: string;
  /** Set by JwtStrategy from the database: the account's revocation point, ms. */
  validAfterMs?: number | null;
  machine?: unknown;
}

@Injectable()
export class StepUpService {
  constructor(
    private readonly config: ConfigService,
    private readonly prisma: PrismaService,
  ) {}

  /**
   * 0.186 (§176, R08): the step-up key, derived for this purpose only
   * (common/purpose-keys.ts). It used to be HMAC(JWT_SECRET ?? '', …): with
   * JWT_SECRET unset every proof was signed with an empty key. A missing or
   * short secret now throws, and boot refuses one before it gets here.
   */
  private key(): Buffer {
    return purposeKey(this.config.get<string>('JWT_SECRET'), 'step-up');
  }

  private sign(body: string): string {
    return createHmac('sha256', this.key()).update(body).digest('base64url');
  }

  /**
   * Mint and set the step-up cookie for this user and session.
   *
   * 0.186 (§176, R08): the proof names the session by its random `sid` as
   * well as its `iat` and the user, and records when it was issued, so it is
   * refused in any other session (even one opened in the same second), and
   * after anything that moves the account's revocation point (sign-out,
   * password or two-factor change, suspension, offboarding). A session with
   * no `sid` (minted before 0.186, under the old key) cannot step up.
   */
  issue(res: Response, userId: string, sessionIat: number | undefined, method: string, sessionSid: string | undefined): Date {
    if (currentMachine()) refuseMachine('a step-up');
    if (!sessionSid || typeof sessionIat !== 'number') {
      throw new ForbiddenException({ code: 'STEP_UP_SESSION_UNBOUND', message: 'Sign in again to confirm it is you.' });
    }
    const now = Date.now();
    const exp = now + STEP_UP_TTL_MS;
    const body = Buffer.from(JSON.stringify({ v: STEP_UP_PROOF_VERSION, sub: userId, sid: sessionIat, ssid: sessionSid, at: now, exp, m: method })).toString('base64url');
    const token = `${body}.${this.sign(body)}`;
    res.cookie(STEP_UP_COOKIE, token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true',
      sameSite: 'strict',
      maxAge: STEP_UP_TTL_MS,
      path: '/',
    });
    return new Date(exp);
  }

  clear(res: Response) {
    res.clearCookie(STEP_UP_COOKIE, { path: '/' });
  }

  /**
   * Validity of the presented step-up for this user/session, or null.
   *
   * 0.186 (§176, R08): null for anything but a person's session: an API key
   * (machine principal) or an integration peer never presents or satisfies a
   * proof. The proof must be this version, signed under the step-up key,
   * for this user, this session's `iat` AND `sid`, unexpired, issued no
   * later than now and no earlier than the account's revocation point.
   */
  read(req: Request, userId: string, sessionIat: number | undefined): { expiresAt: Date; method: string } | null {
    if (isMachine(req.user as { machine?: unknown } | undefined) || currentMachine()) return null;
    const u = req.user as SessionUser | undefined;
    if ((req as { integrationPeer?: unknown }).integrationPeer) return null;
    if (!u || u.sub !== userId || u.iat !== sessionIat || typeof u.sid !== 'string' || !u.sid) return null;
    const raw = (req.cookies as Record<string, string> | undefined)?.[STEP_UP_COOKIE]
      ?? (req.headers?.['x-rem0te-step-up'] as string | undefined);
    if (!raw || typeof raw !== 'string') return null;
    const [body, mac, extra] = raw.split('.');
    if (!body || !mac || extra !== undefined) return null;
    let want: Buffer;
    try { want = Buffer.from(this.sign(body)); } catch { return null; }
    const got = Buffer.from(mac);
    if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
    try {
      const p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as { v?: number; sub?: string; sid?: number; ssid?: string; at?: number; exp?: number; m?: string };
      const now = Date.now();
      if (p.v !== STEP_UP_PROOF_VERSION) return null;
      if (p.sub !== userId) return null;
      if (p.sid !== sessionIat || p.ssid !== u.sid) return null;
      if (typeof p.exp !== 'number' || typeof p.at !== 'number' || typeof p.m !== 'string') return null;
      if (p.exp <= now || p.at > now + ISSUE_SKEW_MS || p.exp - p.at > STEP_UP_TTL_MS) return null;
      // After the user's revocation point (sign-out everywhere, password
      // change, suspension) by the session rule itself (isRevoked): the
      // proof's session must have been issued at or after it.
      if (typeof u.validAfterMs === 'number' && isRevoked(p.sid, new Date(u.validAfterMs))) return null;
      return { expiresAt: new Date(p.exp), method: p.m };
    } catch {
      return null;
    }
  }

  /** Which of this service's actions currently ask (for GET /auth/step-up). */
  enabledActions(): string[] {
    return STEP_UP_ACTIONS.filter((a) => confirmRequired(a));
  }

  /**
   * Throw STEP_UP_REQUIRED unless the confirm policy has `action` off
   * (review.ts confirmRequired: an unread policy or an always-ask key such as
   * passkey.manage asks) or the request carries a valid step-up.
   * `req.user` must already be the authenticated JWT payload.
   */
  async assert(req: Request, action: StepUpAction): Promise<void> {
    // 0.161 (§152): an API key never steps up, whatever the policy says.
    if (isMachine(req.user as { machine?: unknown } | undefined) || currentMachine()) refuseMachine('a step-up');
    if (!confirmRequired(action)) return;
    const user = req.user as { sub?: string; iat?: number } | undefined;
    if (!user?.sub) throw new ForbiddenException('Not authenticated');
    if (this.read(req, user.sub, user.iat)) return;
    throw new ForbiddenException({
      message: 'Confirm it is you to continue: re-enter your password, an authenticator code, or use a passkey.',
      code: 'STEP_UP_REQUIRED',
      action,
    });
  }
}

@Global()
@Module({
  providers: [StepUpService],
  exports: [StepUpService],
})
export class StepUpModule {}
