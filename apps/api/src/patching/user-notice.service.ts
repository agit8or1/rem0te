import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type PatchPolicy, type PatchUserNotice } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { deviceName } from '../chat/chat-policy';
import {
  NOTICE_ANSWERS, NOTICE_WAIT_MS, RESOLVED_QUIET_MS, cleanDeviceLine, deadlineFor, decideDeferral, decideGate, deferralsLeft, settingsOf,
  type Gate, type NoticeKind, type UserNoticeSettings,
} from './user-deferral';

/** The tray device as TrayService.identify returns it (the parts this needs). */
export interface NoticeDevice { endpointId: string; tenantId: string | null; customerId: string | null }

const AnswerDto = z.object({
  noticeId: z.string().regex(/^[a-z0-9]{20,40}$/),
  round: z.number().int().min(0).max(10),
  answer: z.enum(NOTICE_ANSWERS),
  reason: z.string().max(400).optional(),
}).strict();

/**
 * 0.253 (§254, pm.user-deferral): notices to the person at the device and
 * their deferrals. The pure rules are user-deferral.ts; this keeps the rows.
 *
 * Three callers:
 *   - the policy sweep (gate) before a device goes into an install ring
 *     plan or a restart plan — it waits for the person (bounded), leaves the
 *     device out while deferred, or lets it go ahead, and audits every
 *     forced go-ahead at the deadline and every "not notified";
 *   - the tray (forTray, answer): the notice to show, and what the person
 *     did. Every deferral is decided here, never on the device;
 *   - the console (history): who deferred, when, how many remain.
 */
@Injectable()
export class UserNoticeService {
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService, private readonly acl: AccessControlService) {}

  /** The setting that applies to a policy: its series' for a revision, else its own. Anything unreadable is off. */
  async settingsFor(r: Pick<PatchPolicy, 'userNotice' | 'seriesId'>): Promise<UserNoticeSettings | null> {
    if (r.seriesId) {
      const s = await this.prisma.patchPolicySeries.findUnique({ where: { id: r.seriesId }, select: { userNotice: true } });
      return settingsOf(s?.userNotice ?? null);
    }
    return settingsOf(r.userNotice);
  }

  private open(endpointId: string, kind: NoticeKind) {
    return this.prisma.patchUserNotice.findFirst({ where: { endpointId, kind, resolvedAt: null } });
  }

  /**
   * The sweep's turn for one device that is otherwise ready. Creates the
   * notice when there is none, resolves it when the device goes ahead, and
   * records (and audits, once per round) a round no tray showed.
   */
  async gate(r: Pick<PatchPolicy, 'id' | 'tenantId' | 'customerId' | 'userNotice' | 'seriesId'>, endpointId: string, kind: NoticeKind, now = new Date()): Promise<Gate> {
    const s = await this.settingsFor(r);
    let n = await this.open(endpointId, kind);
    if (!n && s?.[kind]) {
      // Resolved a moment ago (the plan was refused and is proposed again): not a new notice.
      const recent = await this.prisma.patchUserNotice.findFirst({ where: { endpointId, kind, resolvedAt: { gt: new Date(now.getTime() - RESOLVED_QUIET_MS) } }, orderBy: { resolvedAt: 'desc' }, select: { resolution: true } });
      if (recent && recent.resolution !== 'notices_off') return { go: 'proceed', resolve: null, why: 'The notice for this was already answered.' };
      try {
        await this.prisma.patchUserNotice.create({
          data: {
            endpointId, customerId: r.customerId, tenantId: r.tenantId, policyId: r.id, kind, issuedAt: now, roundStartedAt: now, deadlineAt: deadlineFor(s, now),
            // 0.301 (pm.user-deferral-closed-notice-limit): the rule it was issued under, read when it is closed.
            issuedMaxDeferrals: s.maxDeferrals, issuedDeadlineHours: s.deadlineHours, issuedWhenNotNotified: s.whenNotNotified,
          },
        });
      } catch (e) {
        // Another sweep issued it first: either way one notice is open and this pass waits.
        if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e;
      }
      return { go: 'wait', why: 'A notice was issued to the person at the device.' };
    }
    // The notice follows the device to the policy that patches it now (a series' next revision, or another policy): the tray and the console read that one's setting.
    if (n && n.policyId !== r.id) n = await this.prisma.patchUserNotice.update({ where: { id: n.id }, data: { policyId: r.id } });
    const g = decideGate(s, kind, n, now);
    if (!n) return g;
    if (g.go === 'proceed' && g.resolve) {
      const done = await this.prisma.patchUserNotice.updateMany({ where: { id: n.id, resolvedAt: null }, data: { resolvedAt: now, resolution: g.resolve, ...(g.resolve === 'not_notified' ? { notNotifiedAt: now, notNotifiedReason: g.why } : {}) } });
      if (done.count === 1) {
        if (g.resolve === 'not_notified') await this.auditNotNotified(n, g.why, 'proceed');
        if (g.resolve === 'deadline') {
          await this.audit.log({
            tenantId: n.tenantId ?? undefined, customerId: n.customerId, action: 'PATCH_FORCED_AFTER_DEADLINE', resource: 'endpoint', resourceId: endpointId,
            meta: { noticeId: n.id, policyId: r.id, kind, deadlineAt: n.deadlineAt.toISOString(), deferrals: n.deferrals, notifiedThisRound: !!n.shownAt, everNotified: !!n.shownAt || n.deferrals > 0 },
          });
        }
      }
    }
    if (g.go === 'exclude' && g.notNotified && !n.notNotifiedAt) {
      const marked = await this.prisma.patchUserNotice.updateMany({ where: { id: n.id, notNotifiedAt: null, resolvedAt: null }, data: { notNotifiedAt: now, notNotifiedReason: g.notNotified } });
      if (marked.count === 1) await this.auditNotNotified(n, g.notNotified, 'hold_until_deadline');
    }
    return g;
  }

  private auditNotNotified(n: PatchUserNotice, reason: string, then: 'proceed' | 'hold_until_deadline') {
    return this.audit.log({
      tenantId: n.tenantId ?? undefined, customerId: n.customerId, action: 'PATCH_USER_NOT_NOTIFIED', resource: 'endpoint', resourceId: n.endpointId,
      meta: { noticeId: n.id, policyId: n.policyId, kind: n.kind, reason, then, deferrals: n.deferrals, deadlineAt: n.deadlineAt.toISOString() },
    });
  }

  // ── The tray ──────────────────────────────────────────────────────────────

  /**
   * The notice a tray should show now, or null: an open notice whose round is
   * waiting (not deferred, not answered, inside its wait). Offered only to a
   * tray that names its Windows account, because a deferral records who.
   */
  async forTray(endpointId: string, localUser: string | null, now = new Date()) {
    if (!localUser) return null;
    const rows = await this.prisma.patchUserNotice.findMany({
      where: { endpointId, resolvedAt: null, continuedAt: null, OR: [{ deferredUntil: null }, { deferredUntil: { lte: now } }] },
      include: { policy: { select: { name: true, userNotice: true, seriesId: true } } },
      orderBy: { issuedAt: 'asc' }, take: 2,
    });
    for (const n of rows) {
      const s = await this.settingsFor(n.policy);
      if (!s?.[n.kind as NoticeKind] || now.getTime() >= n.deadlineAt.getTime()) continue;
      // A round that began at the end of a deferral starts when the sweep next sees it; until then the deferral's end is its start.
      const roundStart = Math.max(n.roundStartedAt.getTime(), n.deferredUntil?.getTime() ?? 0);
      // A round no tray showed is over, unless the device is held for the deadline: then someone who signs in later is still told (and may defer).
      if (now.getTime() - roundStart >= NOTICE_WAIT_MS && !n.shownAt && !n.notNotifiedAt) continue;
      return {
        id: n.id, kind: n.kind as NoticeKind, round: n.deferrals, policy: n.policy.name.slice(0, 120),
        deferralsLeft: deferralsLeft(s, n, now), deferralMinutes: s.deferralMinutes, deadline: n.deadlineAt.toISOString(),
      };
    }
    return null;
  }

  /**
   * What a tray reports about a notice: shown, defer, continue, or cannot
   * show (with why). The notice must be this device's, open, and the round
   * the tray saw. Every deferral is decided by decideDeferral and taken by
   * one conditional update on the count it read, so two sessions cannot
   * both defer the same round. The Windows account is kept on the deferral
   * row, never in the audit log.
   */
  async answer(dev: NoticeDevice, localUserRaw: string | null, raw: unknown, now = new Date()) {
    const p = AnswerDto.safeParse(raw);
    if (!p.success) throw new ConflictException({ code: 'INVALID_REQUEST', message: 'Not a notice answer.' });
    const { noticeId, round, answer } = p.data;
    const localUser = deviceName(localUserRaw);
    if (!localUser) throw new ConflictException({ code: 'TRAY_USER_REQUIRED', message: 'A notice is answered by a named Windows account.' });
    const n = await this.prisma.patchUserNotice.findUnique({ where: { id: noticeId }, include: { policy: { select: { userNotice: true, seriesId: true } } } });
    if (!n || n.endpointId !== dev.endpointId) throw new NotFoundException({ code: 'NOTICE_NOT_FOUND', message: 'No such notice for this device.' });
    if (n.resolvedAt) throw new ConflictException({ code: 'NOTICE_CLOSED', message: 'This notice is closed.' });
    if (n.deferrals !== round) throw new ConflictException({ code: 'NOTICE_STALE', message: 'This notice has moved on since it was shown.' });
    const kind = n.kind as NoticeKind;
    const s = await this.settingsFor(n.policy);
    const base = { id: n.id, deferrals: round, resolvedAt: null };
    switch (answer) {
      case 'shown': {
        // Shown to someone who signed in after a round no tray showed (the device held for the deadline): a new round starts now.
        const late = n.notNotifiedAt ? { roundStartedAt: now, notNotifiedAt: null, cannotShow: null } : {};
        await this.prisma.patchUserNotice.updateMany({ where: { ...base, shownAt: null }, data: { shownAt: now, shownUser: localUser, ...late } });
        return { recorded: 'shown', deferralsLeft: deferralsLeft(s, n, now) };
      }
      case 'cannot_show': {
        // The device takes back its own "shown" (it reports shown just before drawing the window, and this if the window failed): never counted as notified.
        const why = cleanDeviceLine(p.data.reason) ?? 'no reason given';
        await this.prisma.patchUserNotice.updateMany({ where: { ...base, continuedAt: null }, data: { cannotShow: why, shownAt: null, shownUser: null } });
        return { recorded: 'cannot_show' };
      }
      case 'continue': {
        if (!n.shownAt) throw new ConflictException({ code: 'NOT_SHOWN', message: 'The notice has not been shown in this round.' });
        await this.prisma.patchUserNotice.updateMany({ where: { ...base, continuedAt: null }, data: { continuedAt: now, continuedUser: localUser } });
        return { recorded: 'continue' };
      }
      case 'defer': {
        const d = decideDeferral(s, kind, n, now);
        if (!d.ok) {
          await this.audit.log({
            tenantId: n.tenantId ?? undefined, customerId: n.customerId, action: 'PATCH_USER_DEFERRAL_REFUSED', resource: 'endpoint', resourceId: n.endpointId,
            meta: { noticeId: n.id, policyId: n.policyId, kind, code: d.code, deferrals: n.deferrals, deadlineAt: n.deadlineAt.toISOString() },
          });
          throw new ConflictException({ code: d.code, message: d.message });
        }
        const taken = await this.prisma.$transaction(async (tx) => {
          const u = await tx.patchUserNotice.updateMany({
            where: { ...base, shownAt: { not: null } },
            data: { deferrals: d.number, deferredUntil: d.until, roundStartedAt: d.until, shownAt: null, shownUser: null, continuedAt: null, continuedUser: null, cannotShow: null },
          });
          if (u.count !== 1) return false;
          await tx.patchUserDeferral.create({ data: { noticeId: n.id, endpointId: n.endpointId, customerId: n.customerId, number: d.number, localUser, at: now, until: d.until } });
          return true;
        });
        if (!taken) throw new ConflictException({ code: 'NOTICE_STALE', message: 'This notice has moved on since it was shown.' });
        await this.audit.log({
          tenantId: n.tenantId ?? undefined, customerId: n.customerId, action: 'PATCH_USER_DEFERRED', resource: 'endpoint', resourceId: n.endpointId,
          meta: { noticeId: n.id, policyId: n.policyId, kind, number: d.number, max: s!.maxDeferrals, until: d.until.toISOString(), deadlineAt: n.deadlineAt.toISOString() },
        });
        return { recorded: 'defer', until: d.until.toISOString(), deferralsLeft: Math.max(0, s!.maxDeferrals - d.number) };
      }
    }
  }

  // ── The console ───────────────────────────────────────────────────────────

  private async view(rows: (PatchUserNotice & { deferralRows: { number: number; localUser: string; at: Date; until: Date }[]; policy: { id: string; name: string; userNotice: Prisma.JsonValue; seriesId: string | null } })[], now: Date) {
    const out = [];
    for (const n of rows) {
      const s = await this.settingsFor(n.policy);
      // 0.301 (pm.user-deferral-closed-notice-limit): a closed notice reads the limit it was issued under; an
      // open one the setting as it is now (0.253: a changed setting applies to an open notice). A closed notice
      // from before 0.301 has none stored, and says its limit is the current setting's.
      const issued = n.resolvedAt && n.issuedMaxDeferrals !== null;
      out.push({
        id: n.id, kind: n.kind, endpointId: n.endpointId, policy: { id: n.policy.id, name: n.policy.name },
        issuedAt: n.issuedAt, deadlineAt: n.deadlineAt, deferrals: n.deferrals, maxDeferrals: issued ? n.issuedMaxDeferrals : s?.maxDeferrals ?? null,
        limitFrom: n.resolvedAt ? (issued ? 'issued' : 'current_setting') : 'current_setting',
        issuedRule: n.issuedMaxDeferrals !== null ? { maxDeferrals: n.issuedMaxDeferrals, deadlineHours: n.issuedDeadlineHours, whenNotNotified: n.issuedWhenNotNotified } : null,
        deferralsLeft: n.resolvedAt ? 0 : deferralsLeft(s, n, now), deferredUntil: n.deferredUntil,
        shownAt: n.shownAt, shownUser: n.shownUser, continuedAt: n.continuedAt, continuedUser: n.continuedUser,
        notNotifiedAt: n.notNotifiedAt, notNotifiedReason: n.notNotifiedReason, resolvedAt: n.resolvedAt, resolution: n.resolution,
        state: n.resolvedAt ? 'resolved' : n.deferredUntil && n.deferredUntil > now ? 'deferred' : n.notNotifiedAt ? 'not_notified' : 'waiting',
        history: n.deferralRows.map((d) => ({ number: d.number, by: d.localUser, at: d.at, until: d.until })),
      });
    }
    return out;
  }

  private readonly include = { deferralRows: { orderBy: { number: 'asc' as const }, select: { number: true, localUser: true, at: true, until: true } }, policy: { select: { id: true, name: true, userNotice: true, seriesId: true } } };

  /** A device's notices and deferrals, newest first. Scope as the device page. */
  async forEndpoint(actor: ActorContext, endpointId: string, now = new Date()) {
    await this.acl.assertEndpointInScope(actor, endpointId);
    const rows = await this.prisma.patchUserNotice.findMany({ where: { endpointId }, include: this.include, orderBy: { issuedAt: 'desc' }, take: 20 });
    return this.view(rows, now);
  }

  /** A policy's notices (the caller has scoped the policy). */
  async forPolicy(policyId: string, now = new Date()) {
    const rows = await this.prisma.patchUserNotice.findMany({ where: { policyId }, include: this.include, orderBy: { issuedAt: 'desc' }, take: 50 });
    return this.view(rows, now);
  }
}
