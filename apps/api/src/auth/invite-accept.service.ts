import { BadRequestException, ForbiddenException, GoneException, Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { createHmac } from 'node:crypto';
import * as argon2 from 'argon2';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { MfaService } from '../mfa/mfa.service';
import { AuthService } from './auth.service';
import { isRevoked, issueAt, revocationInstant } from './session-revocation';
import {
  ENROL_TICKET_MINUTES, INVITE_MESSAGES, inviteDecision, inviteTokenHash, needsEnrolment, passwordProblem, tokenProblem,
} from './invite-accept';
import { policyFrom, policyRefusal } from './password-policy';

/** The cookie that carries the enrolment ticket, only to /auth/invite. */
export const ENROL_COOKIE = 'invite_enrol';

interface EnrolTicket { sub: string; inv: string; purpose: 'invite-enrol'; iat?: number }

/**
 * Accepting an invitation (0.166, §157). The decisions are in
 * `invite-accept.ts`; this does the one conditional consume and the writes.
 *
 * Order in `accept`, and nothing reads the invitation before step 3:
 *   1. the token's shape and the password policy (input only);
 *   2. the password hashed (argon2id), before anything is consumed;
 *   3. the invitation consumed by ONE conditional UPDATE … RETURNING:
 *      matching hash, not accepted, not expired. No row is one answer,
 *      `INVITE_NOT_VALID`, whatever the reason;
 *   4. the account and its membership in the invitation's tenant read, and
 *      `inviteDecision` applied: a refusal leaves the invitation used;
 *   5. `USER_INVITE_ACCEPTED` with logOrFail (ids and closed values only). A
 *      failed record undoes step 3 (conditional on the time it set) and
 *      changes nothing else;
 *   6. a new or re-added person's password, by one conditional write from
 *      INVITED or DELETED to ACTIVE. An existing account changes nothing.
 */
@Injectable()
export class InviteAcceptService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly mfa: MfaService,
    private readonly auth: AuthService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService,
  ) {}

  private ticketSecret(): string {
    const base = this.config.get<string>('JWT_SECRET')!;
    return createHmac('sha256', base).update('rem0te:invite-enrol:v1').digest('hex');
  }

  private refuse(code: string): never {
    const body = { code, message: INVITE_MESSAGES[code] ?? code };
    if (code === 'INVITE_NOT_VALID') throw new GoneException(body);
    if (code === 'PASSWORD_POLICY') throw new BadRequestException(body);
    throw new ForbiddenException(body);
  }

  async accept(token: string, password: string, ip: string, userAgent: string) {
    // 1. Input only.
    if (tokenProblem(token)) this.refuse('INVITE_NOT_VALID');
    if (passwordProblem(password)) this.refuse('PASSWORD_POLICY');
    // 2. Hashed before the invitation is touched, so a slow hash never holds it.
    const passwordHash = await argon2.hash(password, { type: argon2.argon2id });

    // 3. The one consume. Nothing about the invitation was read first.
    const hash = inviteTokenHash(token);
    const rows = await this.prisma.$queryRaw<{ id: string; tenantId: string; email: string; acceptedAt: Date }[]>`
      UPDATE "Invitation" SET "acceptedAt" = now()
      WHERE "tokenHash" = ${hash} AND "acceptedAt" IS NULL AND "expiresAt" > now()
      RETURNING "id", "tenantId", "email", "acceptedAt"`;
    if (rows.length !== 1) this.refuse('INVITE_NOT_VALID');
    const inv = rows[0];

    const putBack = () => this.prisma.invitation.updateMany({ where: { id: inv.id, acceptedAt: inv.acceptedAt }, data: { acceptedAt: null } }).catch(() => undefined);

    // One read of the tenant's settings: its password rule and requireMfa.
    const settings = await this.prisma.tenantSettings.findUnique({
      where: { tenantId: inv.tenantId },
      select: { requireMfa: true, passwordMinLength: true, passwordRequireMixed: true, passwordRequireSpecial: true },
    });

    // 4. Who it was for, read after it was used.
    const user = await this.prisma.user.findUnique({
      where: { email: inv.email },
      select: {
        id: true, status: true,
        memberships: { where: { tenantId: inv.tenantId }, select: { id: true, customerId: true, isActive: true, customer: { select: { isActive: true, isArchived: true } } } },
        mfaMethods: { where: { type: 'TOTP', isActive: true }, select: { id: true } },
      },
    });
    const m = user?.memberships[0] ?? null;
    const decision = inviteDecision({
      user: user ? { status: user.status } : null,
      membership: m ? { isActive: m.isActive, businessActive: m.customer ? m.customer.isActive && !m.customer.isArchived : null } : null,
    });
    if (decision.kind === 'refused') {
      await this.audit.log({
        tenantId: inv.tenantId, customerId: m?.customerId ?? undefined, actorId: user?.id, actorIp: ip, actorAgent: userAgent,
        action: 'USER_INVITE_ACCEPTED', resource: 'invitation', resourceId: inv.id,
        meta: { invitationId: inv.id, outcome: 'refused', code: decision.code },
      });
      this.refuse(decision.code);
    }
    // The decision above refused every case without a user or membership.
    const u = user!, mm = m!;

    // The tenant's own rule (0.178, §168: password-policy.ts), for the one
    // case that sets a password. An existing account keeps its own and sets
    // nothing here. A refusal puts the invitation back, unused.
    if (decision.kind === 'set_password') {
      const refusal = policyRefusal(password, policyFrom(settings));
      if (refusal) {
        await putBack();
        throw new BadRequestException(refusal);
      }
    }

    const enrol = decision.kind === 'set_password' && needsEnrolment(settings?.requireMfa === true, u.mfaMethods.length > 0);

    // 5. The record first. Without it the invitation is put back, unused.
    await this.audit.logOrFail({
      tenantId: inv.tenantId, customerId: mm.customerId ?? undefined, actorId: u.id, actorIp: ip, actorAgent: userAgent,
      action: 'USER_INVITE_ACCEPTED', resource: 'membership', resourceId: mm.id,
      meta: { invitationId: inv.id, userId: u.id, outcome: decision.kind === 'set_password' ? 'password_set' : 'existing_account', mfaEnrolment: enrol },
    }).catch(async (e) => {
      await putBack();
      throw e;
    });

    if (decision.kind === 'existing_account') {
      // Nothing about an account that already signs in changes here.
      return { outcome: 'existing_account' as const, mfaEnrolment: false, ticket: null };
    }

    // 6. The first password, by one conditional write.
    const sessionsValidAfter = revocationInstant();
    const set = await this.prisma.user.updateMany({
      where: { id: u.id, status: { in: ['INVITED', 'DELETED'] } },
      data: { passwordHash, status: 'ACTIVE', sessionsValidAfter },
    });
    if (set.count !== 1) this.refuse('INVITE_ACCOUNT_INACTIVE');

    const ticket = enrol
      ? this.jwt.sign(
        { sub: u.id, inv: inv.id, purpose: 'invite-enrol', iat: issueAt(sessionsValidAfter) } satisfies EnrolTicket,
        { secret: this.ticketSecret(), expiresIn: `${ENROL_TICKET_MINUTES}m` },
      )
      : null;
    return { outcome: 'password_set' as const, mfaEnrolment: enrol, ticket };
  }

  /** The person an enrolment ticket names, if it is still good. */
  private async ticketUser(ticket: string | undefined): Promise<string> {
    if (!ticket) throw new UnauthorizedException({ code: 'ENROL_TICKET_MISSING', message: 'Open your invitation link again: this step has expired.' });
    let p: EnrolTicket;
    try {
      p = this.jwt.verify<EnrolTicket>(ticket, { secret: this.ticketSecret() });
    } catch {
      throw new UnauthorizedException({ code: 'ENROL_TICKET_MISSING', message: 'This step has expired. Sign in with your new password to set up your authenticator.' });
    }
    if (p.purpose !== 'invite-enrol' || typeof p.sub !== 'string') throw new UnauthorizedException({ code: 'ENROL_TICKET_MISSING', message: 'This step has expired.' });
    const user = await this.prisma.user.findUnique({ where: { id: p.sub }, select: { id: true, status: true, sessionsValidAfter: true } });
    if (!user || user.status !== 'ACTIVE' || isRevoked(p.iat, user.sessionsValidAfter)) {
      throw new UnauthorizedException({ code: 'ENROL_TICKET_MISSING', message: 'This step is no longer valid. Ask whoever invited you for a new link.' });
    }
    return user.id;
  }

  async enrolSetup(ticket: string | undefined) {
    const userId = await this.ticketUser(ticket);
    return this.mfa.generateTotpSetup(userId);
  }

  async enrolConfirm(ticket: string | undefined, code: string, ip: string, userAgent: string) {
    const userId = await this.ticketUser(ticket);
    const { recoveryCodes } = await this.mfa.confirmTotpEnrollment(userId, code);
    const session = await this.auth.signInVerifiedUser(userId, ip, userAgent, 'invite', true);
    return { recoveryCodes, accessToken: 'accessToken' in session ? session.accessToken : null };
  }
}
