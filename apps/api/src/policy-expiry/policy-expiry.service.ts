import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { EmailService } from '../email/email.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { activePause } from '../containment/pause';
import { assertFresh } from '../security-controls/review';
import {
  DEFAULT_POLICY_DAYS, POLICY_KINDS, REMIND_WITHIN_MS, dueReminder, expiryChoice, policyKindWords, reminderMail, reviewDueFrom, reviewState,
  type ExpiryChoice, type ExpiryRequest, type PolicyKind, type ReminderReason,
} from './policy-expiry';

/** Policies looked at per kind and reason per pass, soonest first. */
const REMIND_BATCH = 200;
const Id = /^[A-Za-z0-9_-]{8,64}$/;

/** The row fields a never-expiring policy carries (0160). */
export interface NeverExpireFields { neverExpireById: string; neverExpireAt: Date; reviewDueAt: Date }

/**
 * Signed policy expiry (0.188, R05, §178). The one place that:
 *
 *   - reads a request's expiry (`choose`): absent is 90 days, `neverExpires`
 *     alone is the exception, both are refused;
 *   - asks "confirm it is you" for the exception (`policy.neverexpire`,
 *     default `ask`) — the one step-up site for it — and writes its audit row
 *     with logOrFail before the policy leaves for the signer (`grant`);
 *   - lists never-expiring policies and their reviews, and records a review
 *     (Platform Admin or the customer's Business Owner, the same step-up, a
 *     conditional write and POLICY_REVIEWED in one transaction);
 *   - sends expiry and review reminders (`pass`), 14, 3 and 1 days before,
 *     after §125's rules: a `notifications` pause or outbound mail switched off
 *     holds it (nothing claimed), the claim (unique) and its audit row in one
 *     transaction, then the mail to confirmed recipients of the policy's own
 *     scope only. Never throws into the sweep.
 *
 * `pass` is called once, from PatchPolicyService.sweep, so PATCH_POLICY_SWEEP=off
 * stops it with the patch policies. It has no timer of its own.
 */
@Injectable()
export class PolicyExpiryService {
  private readonly logger = new Logger('PolicyExpiry');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly email: EmailService,
    private readonly acl: AccessControlService,
  ) {}

  /** The request's expiry, or a 400. `maxDays` is the caller's own cap (never above 90). */
  choose(r: ExpiryRequest, maxDays: number = DEFAULT_POLICY_DAYS, minDays = 1): Extract<ExpiryChoice, { ok: true }> {
    const c = expiryChoice(r, maxDays, minDays);
    if (!c.ok) throw new BadRequestException({ code: c.code, message: c.message });
    return c;
  }

  /**
   * The exception: a fresh confirmation (policy.neverexpire), then its audit
   * row (logOrFail), before anything is proposed. Returns the fields the
   * policy's row carries. `policyId` is the id the signed document will carry.
   */
  async grant(actor: ActorContext, freshMethod: string | null, p: { kind: PolicyKind; policyId: string; tenantId: string | null; customerId: string; name: string }, now = new Date()): Promise<NeverExpireFields> {
    this.assertNeverExpire(freshMethod, p.kind);
    return this.record(actor, p, now);
  }

  /** The exception's fresh confirmation alone, for a caller that records it once its row exists (a series). */
  assertNeverExpire(freshMethod: string | null, kind: PolicyKind) {
    assertFresh(freshMethod, { action: 'policy.neverexpire', message: `A ${policyKindWords(kind)} that never expires stands until someone revokes it, with a review every 90 days. Confirm it is you.` });
  }

  /** The exception's audit row (logOrFail), after assertNeverExpire. */
  async record(actor: ActorContext, p: { kind: PolicyKind; policyId: string; tenantId: string | null; customerId: string; name: string }, now = new Date()): Promise<NeverExpireFields> {
    const reviewDueAt = new Date(reviewDueFrom(now.getTime()));
    await this.audit.logOrFail({
      tenantId: p.tenantId ?? undefined, customerId: p.customerId, actorId: actor.userId, actorIp: actor.ip,
      action: 'POLICY_NEVER_EXPIRE_GRANTED', resource: p.kind, resourceId: p.policyId,
      meta: { kind: p.kind, policyId: p.policyId, name: p.name.slice(0, 120), at: now.toISOString(), reviewDueAt: reviewDueAt.toISOString() },
    });
    return { neverExpireById: actor.userId, neverExpireAt: now, reviewDueAt };
  }

  // ── Reviews ────────────────────────────────────────────────────────────────

  /** Platform Admin, or a Business Owner of the customer (not a technician): the people the reminders go to. */
  private mayReview(actor: ActorContext, customerId: string) {
    return actor.isPlatformAdmin || (!actor.machine && !actor.technician && actor.businessId === customerId && this.acl.isBusinessOwner(actor));
  }

  /** Never-expiring live policies the caller may review, soonest review first. */
  async list(actor: ActorContext, businessId: string | undefined, now = new Date()) {
    if (businessId !== undefined && businessId !== '' && !Id.test(businessId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is not an id' });
    const scope = this.acl.resolveScope(actor, businessId || null);
    if (!actor.isPlatformAdmin && !this.mayReview(actor, scope ?? '-')) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Policy reviews are a Platform Admin\'s or the customer\'s Business Owner\'s.' });
    const where = { ...(scope ? { customerId: scope } : {}), reviewDueAt: { not: null } };
    const sel = { id: true, name: true, customerId: true, status: true, neverExpireById: true, neverExpireAt: true, neverExpireLegacy: true, reviewDueAt: true, reviewedAt: true, reviewedById: true } as const;
    const [pp, ps, ap] = await Promise.all([
      this.prisma.patchPolicy.findMany({ where: { ...where, seriesId: null, status: { in: ['AWAITING_APPROVAL', 'ACTIVE'] }, expiresAt: null }, select: sel, orderBy: { reviewDueAt: 'asc' }, take: 200 }),
      this.prisma.patchPolicySeries.findMany({ where: { ...where, status: 'active' }, select: sel, orderBy: { reviewDueAt: 'asc' }, take: 200 }),
      this.prisma.automationPolicy.findMany({ where: { ...where, status: { in: ['AWAITING_APPROVAL', 'ACTIVE'] }, expiresAt: null }, select: { ...sel, taskKind: true }, orderBy: { reviewDueAt: 'asc' }, take: 200 }),
    ]);
    const rows = [
      ...pp.map((r) => ({ kind: 'patch_policy' as const, href: `/patching/policies/${r.id}`, r })),
      ...ps.map((r) => ({ kind: 'patch_series' as const, href: '/patching', r })),
      ...ap.map((r) => ({ kind: 'automation_policy' as const, href: (r as { taskKind?: string }).taskKind === 'restart' ? '/patching' : `/automation/schedules/${r.id}`, r })),
    ];
    const names = new Map((await this.prisma.customer.findMany({ where: { id: { in: [...new Set(rows.map((x) => x.r.customerId))] } }, select: { id: true, name: true } })).map((c) => [c.id, c.name]));
    return rows.map(({ kind, href, r }) => ({
      kind, id: r.id, name: r.name, customerId: r.customerId, customerName: names.get(r.customerId) ?? null, status: r.status, href,
      neverExpireById: r.neverExpireById, neverExpireAt: r.neverExpireAt, legacy: r.neverExpireLegacy,
      reviewDueAt: r.reviewDueAt, reviewedAt: r.reviewedAt, reviewedById: r.reviewedById,
      state: reviewState({ never: true, reviewDueAt: r.reviewDueAt?.getTime() ?? null, reviewedAt: r.reviewedAt?.getTime() ?? null, legacy: r.neverExpireLegacy }, now.getTime()),
      mayReview: this.mayReview(actor, r.customerId),
    })).sort((a, b) => (a.reviewDueAt?.getTime() ?? 0) - (b.reviewDueAt?.getTime() ?? 0));
  }

  /**
   * Record that a never-expiring policy was reviewed and still stands. Who:
   * Platform Admin or the customer's Business Owner. Then the same fresh
   * confirmation as the exception (it renews it for another 90 days), then
   * one conditional write on the review date read, with POLICY_REVIEWED in
   * the same transaction. Replacing the policy is a new policy or revision.
   */
  async review(actor: ActorContext, kind: string, id: string, freshMethod: string | null, now = new Date()) {
    if (!(POLICY_KINDS as readonly string[]).includes(kind) || !Id.test(id)) throw new NotFoundException('Policy not found');
    const k = kind as PolicyKind;
    const row = k === 'patch_policy'
      ? await this.prisma.patchPolicy.findFirst({ where: { id, seriesId: null, status: { in: ['AWAITING_APPROVAL', 'ACTIVE'] }, expiresAt: null }, select: { id: true, name: true, tenantId: true, customerId: true, reviewDueAt: true } })
      : k === 'patch_series'
        ? await this.prisma.patchPolicySeries.findFirst({ where: { id, status: 'active' }, select: { id: true, name: true, tenantId: true, customerId: true, reviewDueAt: true } })
        : await this.prisma.automationPolicy.findFirst({ where: { id, status: { in: ['AWAITING_APPROVAL', 'ACTIVE'] }, expiresAt: null }, select: { id: true, name: true, tenantId: true, customerId: true, reviewDueAt: true } });
    // Another customer's policy, or one the caller may not see, is a 404.
    if (!row || !row.reviewDueAt) throw new NotFoundException('Policy not found');
    if (!actor.isPlatformAdmin) await this.acl.assertBusinessInScope(actor, row.customerId).catch(() => { throw new NotFoundException('Policy not found'); });
    if (!this.mayReview(actor, row.customerId)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin or a Business Owner of this customer can record a review.' });
    assertFresh(freshMethod, { action: 'policy.neverexpire', message: 'Recording a review keeps a never-expiring policy standing for another 90 days. Confirm it is you.' });
    const next = new Date(reviewDueFrom(now.getTime()));
    const data = { reviewedAt: now, reviewedById: actor.userId, reviewDueAt: next, neverExpireLegacy: false };
    const read = { id, reviewDueAt: row.reviewDueAt };
    await this.prisma.$transaction(async (tx) => {
      const c = k === 'patch_policy' ? await tx.patchPolicy.updateMany({ where: { ...read, expiresAt: null }, data })
        : k === 'patch_series' ? await tx.patchPolicySeries.updateMany({ where: read, data })
          : await tx.automationPolicy.updateMany({ where: { ...read, expiresAt: null }, data });
      if (c.count !== 1) throw new ConflictException({ code: 'REVIEW_CHANGED', message: 'Someone recorded a review of this policy meanwhile. Reload it.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'POLICY_REVIEWED', tenantId: row.tenantId ?? undefined, customerId: row.customerId, actorId: actor.userId, actorIp: actor.ip,
          resource: k, resourceId: id, meta: { kind: k, policyId: id, previousDueAt: row.reviewDueAt!.toISOString(), reviewDueAt: next.toISOString() },
        }),
      });
    });
    return { kind: k, id, reviewedAt: now, reviewDueAt: next };
  }

  // ── Reminders ──────────────────────────────────────────────────────────────

  /** Confirmed recipients of the policy's own scope: Platform Admins (global list) and the customer's Business Owners (its own list). */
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

  /** What is due within the reminder window: expiries of live expiring policies and reviews of never-expiring ones. */
  private async candidates(now: number) {
    const soon = { gt: new Date(now), lte: new Date(now + REMIND_WITHIN_MS) };
    const live = { status: { in: ['ACTIVE' as const] }, revokedAt: null };
    const base = { id: true, name: true, tenantId: true, customerId: true, createdAt: true } as const;
    const out: { kind: PolicyKind; reason: ReminderReason; id: string; name: string; tenantId: string | null; customerId: string; dueAt: Date; since: Date }[] = [];
    // Expiries of hand-made policies. A series' revision is renewed by the series a week before (no reminder).
    for (const r of await this.prisma.patchPolicy.findMany({ where: { ...live, seriesId: null, supersededAt: null, expiresAt: soon }, select: { ...base, expiresAt: true }, orderBy: { expiresAt: 'asc' }, take: REMIND_BATCH })) {
      out.push({ kind: 'patch_policy', reason: 'expiry', id: r.id, name: r.name, tenantId: r.tenantId, customerId: r.customerId, dueAt: r.expiresAt!, since: r.createdAt });
    }
    for (const r of await this.prisma.automationPolicy.findMany({ where: { ...live, supersededAt: null, expiresAt: soon }, select: { ...base, expiresAt: true }, orderBy: { expiresAt: 'asc' }, take: REMIND_BATCH })) {
      out.push({ kind: 'automation_policy', reason: 'expiry', id: r.id, name: r.name, tenantId: r.tenantId, customerId: r.customerId, dueAt: r.expiresAt!, since: r.createdAt });
    }
    // Reviews: the period runs from the last review, the exception, or (kept from before 0.188) the upgrade's due date less 30 days.
    const rsel = { ...base, reviewDueAt: true, reviewedAt: true, neverExpireAt: true } as const;
    const since = (r: { reviewedAt: Date | null; neverExpireAt: Date | null; createdAt: Date }) => r.reviewedAt ?? r.neverExpireAt ?? r.createdAt;
    for (const r of await this.prisma.patchPolicy.findMany({ where: { ...live, seriesId: null, expiresAt: null, reviewDueAt: soon }, select: rsel, orderBy: { reviewDueAt: 'asc' }, take: REMIND_BATCH })) {
      out.push({ kind: 'patch_policy', reason: 'review', id: r.id, name: r.name, tenantId: r.tenantId, customerId: r.customerId, dueAt: r.reviewDueAt!, since: since(r) });
    }
    for (const r of await this.prisma.patchPolicySeries.findMany({ where: { status: 'active', reviewDueAt: soon }, select: rsel, orderBy: { reviewDueAt: 'asc' }, take: REMIND_BATCH })) {
      out.push({ kind: 'patch_series', reason: 'review', id: r.id, name: r.name, tenantId: r.tenantId, customerId: r.customerId, dueAt: r.reviewDueAt!, since: since(r) });
    }
    for (const r of await this.prisma.automationPolicy.findMany({ where: { ...live, expiresAt: null, reviewDueAt: soon }, select: rsel, orderBy: { reviewDueAt: 'asc' }, take: REMIND_BATCH })) {
      out.push({ kind: 'automation_policy', reason: 'review', id: r.id, name: r.name, tenantId: r.tenantId, customerId: r.customerId, dueAt: r.reviewDueAt!, since: since(r) });
    }
    return out;
  }

  /** One bounded pass. Returns how many reminders were claimed and how many held, or null when it failed. */
  async pass(now = Date.now()): Promise<{ claimed: number; held: number } | null> {
    let claimed = 0, held = 0;
    try {
      const due = await this.candidates(now);
      if (!due.length) return { claimed, held };
      const claims = await this.prisma.policyExpiryReminder.findMany({
        where: { OR: due.map((d) => ({ policyKind: d.kind, policyId: d.id, reason: d.reason, dueAt: d.dueAt })) }, select: { policyKind: true, policyId: true, reason: true, dueAt: true, days: true },
      });
      let mailOn: boolean | null = null;
      for (const p of due) {
        const mine = claims.filter((c) => c.policyKind === p.kind && c.policyId === p.id && c.reason === p.reason && c.dueAt.getTime() === p.dueAt.getTime()).map((c) => c.days);
        const days = dueReminder({ dueAt: p.dueAt.getTime(), since: p.since.getTime() }, mine, now);
        if (days === null) continue;
        if (await activePause(this.prisma, 'notifications', p.customerId)) { held++; continue; }
        mailOn ??= (await this.email.status()).enabled;
        if (!mailOn) { held++; continue; }
        const to = await this.recipientsFor(p.customerId);
        try {
          await this.prisma.$transaction(async (tx) => {
            await tx.policyExpiryReminder.create({ data: { id: randomBytes(16).toString('hex'), policyKind: p.kind, policyId: p.id, reason: p.reason, dueAt: p.dueAt, days, tenantId: p.tenantId, customerId: p.customerId, recipients: to.length, createdAt: new Date(now) } });
            await tx.activityLog.create({
              data: this.audit.entry({
                action: 'POLICY_EXPIRY_REMINDED', tenantId: p.tenantId ?? undefined, customerId: p.customerId, resource: p.kind, resourceId: p.id,
                meta: { kind: p.kind, policyId: p.id, reason: p.reason, dueAt: p.dueAt.toISOString(), days, recipients: to.length },
              }),
            });
          });
        } catch (err) {
          // Another process claimed this threshold first (the unique index): its claim stands.
          if ((err as { code?: string })?.code === 'P2002') continue;
          throw err;
        }
        claimed++;
        const mail = reminderMail({ kind: p.kind, policyId: p.id, name: p.name, customerId: p.customerId, reason: p.reason, dueAt: p.dueAt.getTime(), days });
        for (const r of to) await this.email.sendToRecipients([r.id], r.scopeKey, mail, { customerId: r.customerId ?? p.customerId });
      }
      if (claimed || held) this.logger.log(`policy reminders: ${claimed} sent, ${held} held`);
      return { claimed, held };
    } catch (err) {
      this.logger.warn(`policy reminders failed: ${(err as Error).name}`);
      return null;
    }
  }
}
