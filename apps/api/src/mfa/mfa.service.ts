import { Injectable, BadRequestException, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { authenticator } from 'otplib';
import * as qrcode from 'qrcode';
import * as argon2 from 'argon2';
import * as crypto from 'crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { revocationInstant } from '../auth/session-revocation';
import { AuditService } from '../audit/audit.service';

@Injectable()
export class MfaService {
  private readonly encKey: Buffer;
  // Per-account backoff for TOTP and recovery-code attempts. Login throttling
  // is per IP, and a partial token stays usable for ten minutes, so an
  // attacker holding a password could spread a million-code search across
  // addresses. 0.183 (§173, L5): counted in the database (MfaLockout), as the
  // password lockout has been since 0.59, so a restart or a second API
  // process no longer forgets the failures. Cleared on success.
  private static readonly TOTP_MAX_FAILURES = 5;
  private static readonly TOTP_LOCKOUT_MS = 15 * 60_000;

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
    private readonly audit: AuditService,
  ) {
    const rawKey = config.get<string>('ENCRYPTION_KEY');
    if (!rawKey || !/^[0-9a-fA-F]{64}$/.test(rawKey) || rawKey.toLowerCase() === '0'.repeat(64)) {
      throw new Error('ENCRYPTION_KEY is missing or invalid — refusing to start. Set a 64-hex-char key.');
    }
    this.encKey = Buffer.from(rawKey, 'hex');
  }

  async generateTotpSetup(userId: string): Promise<{ secret: string; qrCodeUrl: string; otpauthUrl: string }> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user) throw new NotFoundException('User not found');

    // Starting a new setup used to overwrite the secret and mark the method
    // inactive — switching MFA off with no code. A stolen session could
    // downgrade the account in one request. Replacing an authenticator now
    // means disabling it first, which takes a current code.
    const active = await this.prisma.userMfaMethod.findFirst({
      where: { userId, type: 'TOTP', isActive: true }, select: { id: true },
    });
    if (active) {
      throw new BadRequestException('Two-factor authentication is already on. Turn it off with a current code before setting up a new authenticator.');
    }

    const secret = authenticator.generateSecret(20);
    const issuer = this.config.get<string>('MFA_ISSUER', 'RebootRemote');
    const otpauthUrl = authenticator.keyuri(user.email, issuer, secret);
    const qrCodeUrl = await qrcode.toDataURL(otpauthUrl);
    const encryptedSecret = this.encrypt(secret);

    const existing = await this.prisma.userMfaMethod.findFirst({
      where: { userId, type: 'TOTP' },
    });

    if (existing) {
      await this.prisma.userMfaMethod.update({
        where: { id: existing.id },
        data: { totpSecret: encryptedSecret, isActive: false },
      });
    } else {
      await this.prisma.userMfaMethod.create({
        data: { userId, type: 'TOTP', totpSecret: encryptedSecret, isActive: false },
      });
    }

    return { secret, qrCodeUrl, otpauthUrl };
  }

  async confirmTotpEnrollment(userId: string, code: string, via?: 'sign-in'): Promise<{ recoveryCodes: string[] }> {
    const method = await this.prisma.userMfaMethod.findFirst({ where: { userId, type: 'TOTP' } });
    if (!method?.totpSecret) throw new BadRequestException('TOTP setup not initiated');

    if (method.isActive) throw new BadRequestException('Two-factor authentication is already on');

    const secret = this.decrypt(method.totpSecret);
    const step = this.matchingStep(code, secret);
    if (step === null) throw new BadRequestException('Invalid TOTP code');

    // 0.178 (§168): the code's step is claimed first, by one conditional
    // write on the still-off authenticator and the secret the code was
    // checked against. Two confirmations racing one code claim it once, so
    // only one goes on to the record, the switch-on, the recovery codes (and,
    // at sign-in, a session); a setup that replaced the secret in between
    // claims nothing.
    const claimed = await this.prisma.userMfaMethod.updateMany({
      where: { id: method.id, isActive: false, totpSecret: method.totpSecret, OR: [{ lastTotpStep: null }, { lastTotpStep: { lt: step } }] },
      data: { lastTotpStep: step },
    });
    if (claimed.count !== 1) throw new BadRequestException('Two-factor authentication is already on, or that code was already used');

    // 0.164: recovery codes are credentials. The record is written first, and
    // a failed record refuses the enrolment before anything changes
    // (logOrFail): the second factor stays off and no code is made.
    // 0.178 (§168): an enrolment at sign-in says so (`via`), nothing more.
    await this.audit.logOrFail({ action: 'MFA_ENROLLED', actorId: userId, resource: 'user', resourceId: userId, ...(via ? { meta: { via } } : {}) });

    // Then on, conditionally on the step this call claimed.
    const on = await this.prisma.userMfaMethod.updateMany({
      where: { id: method.id, isActive: false, totpSecret: method.totpSecret, lastTotpStep: step }, data: { isActive: true, lastTotpStep: step },
    });
    if (on.count !== 1) throw new BadRequestException('Two-factor authentication is already on');

    const recoveryCodes = await this.generateAndStoreRecoveryCodes(userId);

    return { recoveryCodes };
  }

  /** 0.183 (§173, L5): is this account locked out of this kind of code? */
  private async locked(userId: string, kind: 'totp' | 'recovery', now: Date): Promise<boolean> {
    const row = await this.prisma.mfaLockout.findUnique({ where: { userId_kind: { userId, kind } }, select: { count: true, until: true } });
    return !!row && row.count >= MfaService.TOTP_MAX_FAILURES && row.until > now;
  }

  /**
   * 0.183 (§173, L5): count one failure, atomically. A window starts at the
   * first failure and lasts TOTP_LOCKOUT_MS; the fifth failure inside it
   * locks for TOTP_LOCKOUT_MS from then. Returns the count.
   */
  private async fail(userId: string, kind: 'totp' | 'recovery', now: Date): Promise<number> {
    const fresh = new Date(now.getTime() + MfaService.TOTP_LOCKOUT_MS);
    const max = MfaService.TOTP_MAX_FAILURES;
    const rows = await this.prisma.$queryRaw<{ count: number }[]>(Prisma.sql`
      INSERT INTO "MfaLockout" ("userId", "kind", "count", "until", "updatedAt")
      VALUES (${userId}, ${kind}, 1, ${fresh}, ${now})
      ON CONFLICT ("userId", "kind") DO UPDATE SET
        "count" = CASE WHEN "MfaLockout"."until" <= ${now} THEN 1 ELSE "MfaLockout"."count" + 1 END,
        "until" = CASE WHEN "MfaLockout"."until" <= ${now} THEN ${fresh}
                       WHEN "MfaLockout"."count" + 1 >= ${max} THEN ${fresh}
                       ELSE "MfaLockout"."until" END,
        "updatedAt" = ${now}
      RETURNING "count"`);
    return Number(rows[0]?.count ?? 0);
  }

  private async cleared(userId: string, kind: 'totp' | 'recovery') {
    await this.prisma.mfaLockout.deleteMany({ where: { userId, kind } });
  }

  async verifyTotp(userId: string, code: string): Promise<boolean> {
    const now = new Date();
    if (await this.locked(userId, 'totp', now)) {
      await this.audit.log({ action: 'LOGIN_FAILURE', actorId: userId, resource: 'user', resourceId: userId, meta: { reason: 'totp_locked' } });
      return false;
    }

    const method = await this.prisma.userMfaMethod.findFirst({
      where: { userId, type: 'TOTP', isActive: true },
    });
    if (!method?.totpSecret) return false;
    const secret = this.decrypt(method.totpSecret);
    const step = this.matchingStep(code, secret);

    // Single use: the conditional update is the check, so two requests racing
    // the same code cannot both win.
    const accepted = step !== null && (await this.prisma.userMfaMethod.updateMany({
      where: {
        id: method.id,
        OR: [{ lastTotpStep: null }, { lastTotpStep: { lt: step } }],
      },
      data: { lastTotpStep: step },
    })).count === 1;

    if (accepted) {
      await this.cleared(userId, 'totp');
      return true;
    }

    const count = await this.fail(userId, 'totp', now);
    if (count >= MfaService.TOTP_MAX_FAILURES) {
      await this.audit.log({ action: 'LOGIN_FAILURE', actorId: userId, resource: 'user', resourceId: userId, meta: { reason: 'totp_lockout', attempts: count } });
    }
    return false;
  }

  /** The TOTP time step `code` is valid for, or null. */
  private matchingStep(code: string, secret: string): number | null {
    const delta = authenticator.checkDelta(code, secret);
    if (delta === null) return null;
    return Math.floor(Date.now() / 1000 / (authenticator.allOptions().step ?? 30)) + delta;
  }

  /**
   * End every session this account holds. A session JWT is otherwise valid
   * for its full lifetime whatever happens to the account; JwtStrategy
   * refuses any token issued before this instant.
   */
  async revokeSessions(userId: string): Promise<void> {
    await this.prisma.user.update({ where: { id: userId }, data: { sessionsValidAfter: revocationInstant() } });
  }

  async verifyRecoveryCode(userId: string, code: string): Promise<boolean> {
    const now = new Date();
    // 0.164: locked only once five failures are counted. Until then the
    // row's time is the end of the counting window, and testing it alone
    // locked the path after a single mistyped code.
    if (await this.locked(userId, 'recovery', now)) {
      await this.audit.log({ action: 'RECOVERY_CODE_BLOCKED', actorId: userId, resource: 'user', resourceId: userId });
      return false;
    }

    const methods = await this.prisma.userMfaMethod.findMany({
      where: { userId, type: 'RECOVERY_CODE', isActive: true, usedAt: null },
    });

    for (const method of methods) {
      if (!method.codeHash) continue;
      const match = await argon2.verify(method.codeHash, code.toUpperCase());
      if (match) {
        await this.prisma.userMfaMethod.update({
          where: { id: method.id },
          data: { usedAt: new Date(), isActive: false },
        });
        await this.cleared(userId, 'recovery');
        await this.audit.log({ action: 'RECOVERY_CODE_USED', actorId: userId, resource: 'user', resourceId: userId });
        return true;
      }
    }

    // Track failure. After 5 wrong attempts within 15 minutes, lock this user out
    // of the recovery-code path for 15 minutes.
    if ((await this.fail(userId, 'recovery', now)) >= MfaService.TOTP_MAX_FAILURES) {
      await this.audit.log({ action: 'RECOVERY_CODE_LOCKOUT', actorId: userId, resource: 'user', resourceId: userId });
    }
    return false;
  }

  async resetTotp(userId: string, actorId: string): Promise<void> {
    await this.prisma.userMfaMethod.deleteMany({ where: { userId } });
    await this.revokeSessions(userId);
    await this.audit.log({ action: 'MFA_RESET', actorId, resource: 'user', resourceId: userId });
  }

  async getTotpStatus(userId: string) {
    const totp = await this.prisma.userMfaMethod.findFirst({
      where: { userId, type: 'TOTP', isActive: true },
    });
    const recoveryCodesRemaining = await this.prisma.userMfaMethod.count({
      where: { userId, type: 'RECOVERY_CODE', isActive: true, usedAt: null },
    });
    return { enrolled: !!totp, recoveryCodesRemaining };
  }

  private async generateAndStoreRecoveryCodes(userId: string): Promise<string[]> {
    await this.prisma.userMfaMethod.deleteMany({ where: { userId, type: 'RECOVERY_CODE' } });
    const codes: string[] = [];
    for (let i = 0; i < 10; i++) {
      const code = crypto.randomBytes(5).toString('hex').toUpperCase();
      codes.push(code);
      const codeHash = await argon2.hash(code, { type: argon2.argon2id });
      await this.prisma.userMfaMethod.create({
        data: { userId, type: 'RECOVERY_CODE', codeHash, isActive: true },
      });
    }
    return codes;
  }

  private encrypt(text: string): string {
    // 12 bytes is the GCM standard nonce length. The IV is stored with each
    // record, so anything written when this was 16 still decrypts.
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encKey, iv);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
  }

  async disableTotp(userId: string, code: string): Promise<{ success: boolean }> {
    const method = await this.prisma.userMfaMethod.findFirst({ where: { userId, type: 'TOTP', isActive: true } });
    if (!method?.totpSecret) throw new BadRequestException('TOTP is not enabled');
    // Through verifyTotp so the lockout and single-use rules apply here too.
    if (!(await this.verifyTotp(userId, code))) throw new BadRequestException('Invalid TOTP code');
    await this.prisma.userMfaMethod.update({ where: { id: method.id }, data: { isActive: false } });
    await this.revokeSessions(userId);
    await this.audit.log({ actorId: userId, action: 'MFA_RESET', resource: 'user', resourceId: userId, meta: { self: true } });
    return { success: true };
  }

  private decrypt(data: string): string {
    const [ivHex, authTagHex, encHex] = data.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const enc = Buffer.from(encHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encKey, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);
    return decipher.update(enc).toString('utf8') + decipher.final('utf8');
  }
}
