import { Injectable, Logger } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { EmailService } from '../email/email.service';
import { activePause } from '../containment/pause';
import { controlById } from './controls';
import { REMIND_WITHIN_MS, dueReminder, reminderMail } from './exception-reminders';

/** Open exceptions looked at per pass, soonest expiry first. */
const REMIND_BATCH = 200;

/**
 * Expiry reminders for security exceptions (0.133, sec.exception-reminders,
 * §125; docs/security-exceptions.md). The only writer of
 * SecurityExceptionReminder.
 *
 * `pass` is called once, from SecurityScoresService.sweep, right after the
 * exceptions' own reconcile (which ends expired ones), so the score sweep's
 * off switch stops it with the scores. It has no timer of its own.
 *
 * For each open exception expiring within 14 days, exception-reminders.ts
 * (pure) names the reminder due, if any. Then, in this order:
 *   1. a `notifications` pause on the business, or a global one, holds it:
 *      nothing is claimed, so it goes when the pause lifts;
 *   2. with outbound mail switched off nothing is claimed either;
 *   3. the recipients: confirmed addresses only (EmailRecipient with
 *      verifiedAt), of the right scope — Platform Admins on the global list,
 *      the business's Business Owners on that business's list. Both hold
 *      security:view; nobody else is sent a reminder;
 *   4. the claim: one insert of (exception, threshold) — unique, so a
 *      reminder goes out at most once per exception per threshold whatever
 *      the number of API processes — and its audit row
 *      (SECURITY_EXCEPTION_REMINDED), in one transaction;
 *   5. the send, through EmailService.sendToRecipients, which again uses only
 *      recipients still confirmed in that scope and again checks the pause.
 *
 * Mail and audit carry ids, the control and the expiry, never the
 * exception's reason. Never throws into the sweep.
 */
@Injectable()
export class SecurityExceptionRemindersService {
  private readonly logger = new Logger('SecurityExceptionReminders');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly email: EmailService,
  ) {}

  /** The confirmed recipients a reminder for this business goes to: the Platform Admins' (global list) and its Business Owners' (its own list). */
  private async recipientsFor(customerId: string): Promise<{ id: string; scopeKey: string; address: string; customerId: string | null }[]> {
    const admins = await this.prisma.user.findMany({ where: { isPlatformAdmin: true, status: 'ACTIVE' }, select: { email: true }, take: 100 });
    const owners = await this.prisma.user.findMany({
      where: { status: 'ACTIVE', memberships: { some: { customerId, isActive: true, role: { type: 'BUSINESS_OWNER' } } } },
      select: { email: true }, take: 100,
    });
    const want = [
      ...admins.map((u) => ({ address: u.email.toLowerCase(), scopeKey: 'global' })),
      ...owners.map((u) => ({ address: u.email.toLowerCase(), scopeKey: `b:${customerId}` })),
    ];
    if (!want.length) return [];
    const rows = await this.prisma.emailRecipient.findMany({
      where: { verifiedAt: { not: null }, OR: want.map((w) => ({ address: w.address, scopeKey: w.scopeKey })) },
      select: { id: true, scopeKey: true, address: true, customerId: true }, orderBy: { id: 'asc' },
    });
    const seen = new Set<string>();
    return rows.filter((r) => (seen.has(r.address) ? false : (seen.add(r.address), true)));
  }

  /** One bounded pass. Returns how many reminders were claimed and how many held, or null when it failed. */
  async pass(now = Date.now()): Promise<{ claimed: number; held: number } | null> {
    let claimed = 0, held = 0;
    try {
      const open = await this.prisma.securityException.findMany({
        where: { endedAt: null, expiresAt: { gt: new Date(now), lte: new Date(now + REMIND_WITHIN_MS) } },
        orderBy: [{ expiresAt: 'asc' }, { id: 'asc' }], take: REMIND_BATCH,
        select: { id: true, tenantId: true, customerId: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, expiresAt: true, createdAt: true, endedAt: true, reminders: { select: { days: true } } },
      });
      let mailOn: boolean | null = null;
      for (const e of open) {
        const days = dueReminder({ expiresAt: e.expiresAt.getTime(), createdAt: e.createdAt.getTime(), endedAt: e.endedAt ? e.endedAt.getTime() : null }, e.reminders.map((r) => r.days), now);
        if (days === null) continue;
        if (await activePause(this.prisma, 'notifications', e.customerId)) { held++; continue; }
        mailOn ??= (await this.email.status()).enabled;
        if (!mailOn) { held++; continue; }
        const to = await this.recipientsFor(e.customerId);
        try {
          await this.prisma.$transaction(async (tx) => {
            await tx.securityExceptionReminder.create({ data: { id: randomBytes(16).toString('hex'), exceptionId: e.id, tenantId: e.tenantId, customerId: e.customerId, days, recipients: to.length, createdAt: new Date(now) } });
            await tx.activityLog.create({
              data: this.audit.entry({
                action: 'SECURITY_EXCEPTION_REMINDED', tenantId: e.tenantId, customerId: e.customerId,
                resource: 'security_exception', resourceId: e.id,
                meta: { exceptionId: e.id, controlId: e.controlId, scope: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, expiresAt: e.expiresAt.toISOString(), days, recipients: to.length },
              }),
            });
          });
        } catch (err) {
          // Another process claimed this threshold first (the unique index), or the exception ended meanwhile (0122's trigger): its claim stands.
          const c = (err as { code?: string })?.code;
          if (c === 'P2002' || c === 'P2010' || /check_violation|not an open exception/.test(String((err as Error)?.message))) continue;
          throw err;
        }
        claimed++;
        const mail = reminderMail({
          exceptionId: e.id, controlId: e.controlId, controlTitle: controlById(e.controlId)?.title ?? e.controlId, scopeKind: e.scopeKind,
          endpointId: e.endpointId, groupId: e.groupId, customerId: e.customerId, expiresAt: e.expiresAt.getTime(), days,
        });
        for (const r of to) await this.email.sendToRecipients([r.id], r.scopeKey, mail, { customerId: r.customerId ?? e.customerId });
      }
      if (claimed || held) this.logger.log(`exception reminders: ${claimed} sent, ${held} held`);
      return { claimed, held };
    } catch (err) {
      this.logger.warn(`exception reminders failed: ${(err as Error).name}`);
      return null;
    }
  }
}
