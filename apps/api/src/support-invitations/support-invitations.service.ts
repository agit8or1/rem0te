import {
  BadRequestException, ConflictException, ForbiddenException, GoneException, Injectable, Logger, NotFoundException,
  OnModuleDestroy, OnModuleInit, Optional, ServiceUnavailableException,
} from '@nestjs/common';
import { ActivityAction, Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP } from '../rbac/capabilities';
import { AccessRevocationEvents, type AccessRevokedEvent } from '../offboarding/access-revocation-events';
import { PlatformSettingsService } from '../platform/platform-settings.service';
import { RustdeskService } from '../common/rustdesk.service';
import { ContainmentService } from '../containment/containment.service';
import { QuickConnectService } from '../quick-connect/quick-connect.service';
import { assertFresh } from '../security-controls/review';
import { publicBranding } from '../tenants/logo-url';
import {
  CONNECT_WINDOW_MS, LIVE_STATUSES, ROW_RETENTION_MS, cleanText, connectRefusal, digestsEqual, displayName, effectiveStatus,
  expiryMinutes, hashInvitationToken, newInvitationToken, normaliseRustdeskId, publicRefusal, tokenShapeOk,
  EXPIRY_MAX_MINUTES, EXPIRY_MIN_MINUTES, REVOKE_REASONS, revokeReasonText, revokerFor, storedRevokeTrigger,
  type InvitationStatus, type RevokeReason,
} from './invitation-policy';

/** Most invitations one technician may have live (not used, expired or revoked) at once. */
export const LIVE_PER_TECHNICIAN = 10;
const SWEEP_MS = 60_000;

const GONE = {
  code: 'INVITATION_NOT_VALID',
  message: 'This support link is not valid. It may have been used already, have expired or been withdrawn. Ask the person helping you for a new one.',
};
const AUDIT_FAILED = { code: 'AUDIT_UNAVAILABLE', message: 'This was not done: the audit log could not be written. Try again shortly.' };

const ROW_SELECT = {
  id: true, tenantId: true, customerId: true, createdById: true, tokenHash: true, status: true, contactName: true, note: true,
  expiresAt: true, openedAt: true, usedAt: true, rustdeskId: true, revokedAt: true, expiredAt: true, sessionId: true, createdAt: true,
} satisfies Prisma.SupportInvitationSelect;
type Row = Prisma.SupportInvitationGetPayload<{ select: typeof ROW_SELECT }>;

/**
 * Single-use, expiring support invitations (0.241, §237, ra.support-invitations).
 *
 * A technician who may use Quick Connect makes a link for one person at one
 * customer. The person opens it, downloads the RustDesk client this server
 * preconfigures (the same download as /quick), and sends back the ID it
 * shows. The technician then connects through Quick Connect; RustDesk on the
 * person's screen asks them to accept, and they can disconnect at any time.
 *
 * What Rem0te enforces here, and only here: who may make one (the Quick
 * Connect permission and switches, the customer in scope, a fresh
 * confirmation when the policy asks), the link's single use, its expiry and
 * revocation, who may connect with the ID (the technician who made it, for an
 * hour), and an audit row for every step, written in the same transaction as
 * the step. What it does not and cannot enforce: the person's consent and the
 * session itself. Those are RustDesk's, on the person's machine.
 */
@Injectable()
export class SupportInvitationsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SupportInvitationsService.name);
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly platformSettings: PlatformSettingsService,
    private readonly rustdesk: RustdeskService,
    private readonly containment: ContainmentService,
    private readonly quickConnect: QuickConnectService,
    private readonly actors: ActorResolverService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
  ) {}

  onModuleInit() {
    // 0.244.1 (§241): every path that takes access away or narrows it says so
    // (access-revocation-events.ts). A maker who can no longer make an
    // invitation in that customer loses the ones still waiting there.
    this.revocations?.on('support-invitations', (e: AccessRevokedEvent) => this.withdrawForPerson(e.userId, {
      customerId: e.customerId, reason: 'access_lost', trigger: e.trigger, actorId: e.actorId, actorIp: e.actorIp, onlyIfLost: true,
    }));
    this.timer = setInterval(() => { this.sweep().catch((e) => this.logger.error('Support invitation sweep failed', e)); }, SWEEP_MS);
    this.timer.unref?.();
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── One step and its audit row, together ────────────────────────────────

  /**
   * A conditional update and its audit row in one transaction: the step is
   * never taken without its record, and a refused record undoes the step
   * (AUDIT_UNAVAILABLE). Returns false when the condition no longer held.
   * `revocation` (0.246.1, §245) is a revocation's reason and trigger,
   * written in the same update as the status.
   */
  private async step(
    where: Prisma.SupportInvitationWhereInput, data: Prisma.SupportInvitationUpdateManyMutationInput,
    entry: Parameters<AuditService['entry']>[0],
    revocation?: { revokeReason: RevokeReason; revokeTrigger: string | null },
  ): Promise<boolean> {
    if (revocation) data = { ...data, ...revocation };
    return this.prisma.$transaction(async (tx) => {
      const r = await tx.supportInvitation.updateMany({ where, data });
      if (r.count !== 1) return false;
      try {
        await tx.activityLog.create({ data: this.audit.entry(entry) });
      } catch {
        throw new ServiceUnavailableException(AUDIT_FAILED);
      }
      return true;
    });
  }

  private entry(row: Pick<Row, 'id' | 'tenantId' | 'customerId'>, action: ActivityAction, extra: { actorId?: string; ip?: string; meta?: Record<string, unknown> } = {}) {
    return {
      action, tenantId: row.tenantId, customerId: row.customerId, actorId: extra.actorId, actorIp: extra.ip,
      resource: 'support_invitation', resourceId: row.id, meta: { invitationId: row.id, ...(extra.meta ?? {}) },
    };
  }

  /** A live row past its expiry becomes EXPIRED, once, with its row. */
  private async expire(row: Pick<Row, 'id' | 'tenantId' | 'customerId'>, by: 'sweep' | 'open' | 'accept' | 'technician', now: Date) {
    return this.step(
      { id: row.id, status: { in: [...LIVE_STATUSES] }, expiresAt: { lte: now } },
      { status: 'EXPIRED', expiredAt: now },
      this.entry(row, 'SUPPORT_INVITATION_EXPIRED', { meta: { noticedBy: by } }),
    );
  }

  // ── The maker leaving (0.244.1, §241) ────────────────────────────────────

  /**
   * Whether the person who made an invitation could make it now: an active
   * account, a live path into its customer (their own membership, an
   * assignment, or Platform Admin) and the Quick Connect permission there.
   * The same actor every request and every redemption is rebuilt with
   * (ActorResolverService), so a membership removed, suspended or moved, an
   * assignment revoked or expired, or the permission taken away all answer
   * false. The platform and customer switches are checked where a link is
   * used (refuseOrPass), not here: switching Quick Connect off withdraws
   * nobody's invitation for good.
   */
  async makerMayStillInvite(row: { createdById: string; tenantId: string; customerId: string }): Promise<boolean> {
    const ctx = await this.actors.contextFor(row.createdById, row.tenantId, row.customerId);
    if (!ctx) return false;
    if (!ctx.isPlatformAdmin && ctx.businessId !== row.customerId) return false;
    return this.acl.can(ctx, CAP.QUICK_CONNECT);
  }

  /**
   * Revoke a person's waiting invitations, each with its audited reason, in
   * the step's own transaction (step()): those still live and in date, and
   * those used inside their connect window (revoking ends it). `customerId`
   * null is every customer. Offboarding calls it outright (`onlyIfLost`
   * false, reason 'offboarding'); the access-loss listener calls it for
   * every loss and revokes only where makerMayStillInvite says no (reason
   * 'access_lost'). Returns how many were revoked.
   */
  async withdrawForPerson(userId: string, o: {
    customerId: string | null; reason: 'offboarding' | 'access_lost'; trigger?: string; actorId: string | null; actorIp?: string; onlyIfLost: boolean;
  }): Promise<number> {
    const now = new Date();
    const rows = await this.prisma.supportInvitation.findMany({
      where: {
        createdById: userId, ...(o.customerId ? { customerId: o.customerId } : {}),
        OR: [
          { status: { in: [...LIVE_STATUSES] }, expiresAt: { gt: now } },
          { status: 'USED', usedAt: { gt: new Date(now.getTime() - CONNECT_WINDOW_MS) } },
        ],
      },
      select: { id: true, tenantId: true, customerId: true, createdById: true, status: true },
    });
    let revoked = 0;
    // 0.246.1 (§245): the reason and its trigger go on the row with the status,
    // in the step's transaction, so the list says why without the audit log.
    const revokeTrigger = storedRevokeTrigger(o.trigger);
    for (const row of rows) {
      if (o.onlyIfLost && await this.makerMayStillInvite(row)) continue;
      const ok = await this.step(
        { id: row.id, OR: [{ status: { in: [...LIVE_STATUSES] }, expiresAt: { gt: now } }, { status: 'USED' }] },
        { status: 'REVOKED', revokedAt: now, revokedById: o.actorId },
        this.entry(row, 'SUPPORT_INVITATION_REVOKED', {
          actorId: o.actorId ?? undefined, ip: o.actorIp,
          meta: { from: row.status, reason: o.reason, technicianId: userId, ...(o.trigger ? { trigger: o.trigger } : {}) },
        }),
        { revokeReason: o.reason, revokeTrigger },
      );
      if (ok) revoked++;
    }
    return revoked;
  }

  // ── Technician side ──────────────────────────────────────────────────────

  async create(
    actor: ActorContext,
    dto: { businessId?: string; expiresInMinutes?: unknown; contactName?: unknown; note?: unknown },
    freshMethod: string | null,
  ) {
    if (actor.machine) throw new ForbiddenException('Support invitations are made by a person, not an API key.');
    // The customer: the caller's own, or (a Platform Admin only) the one named.
    // A customer-scoped technician naming another customer is a 403 here.
    const customerId = this.acl.requireScope(actor, dto.businessId);
    const minutes = expiryMinutes(dto.expiresInMinutes);
    if (minutes === null) {
      throw new BadRequestException({ code: 'INVITATION_EXPIRY', message: `Choose an expiry from ${EXPIRY_MIN_MINUTES} to ${EXPIRY_MAX_MINUTES} minutes.` });
    }
    const customer = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } });
    if (!customer || (!actor.isPlatformAdmin && actor.tenantId && customer.tenantId !== actor.tenantId)) throw new NotFoundException('Customer not found');
    const why = await this.quickConnect.refusalIn(actor, customerId);
    if (why) throw new ForbiddenException(why);
    assertFresh(freshMethod, { action: 'support.invitation', message: 'Confirm it is you to make a support invitation.' });
    await this.containment.assertOpen('remote', customerId);

    const now = new Date();
    const live = await this.prisma.supportInvitation.count({
      where: { createdById: actor.userId, status: { in: [...LIVE_STATUSES] }, expiresAt: { gt: now } },
    });
    if (live >= LIVE_PER_TECHNICIAN) {
      throw new ConflictException({ code: 'INVITATION_LIMIT', message: `You already have ${LIVE_PER_TECHNICIAN} invitations waiting. Revoke one, or wait for one to be used or expire.` });
    }

    const { token, tokenHash } = newInvitationToken();
    const expiresAt = new Date(now.getTime() + minutes * 60_000);
    const contactName = cleanText(dto.contactName, 120);
    const note = cleanText(dto.note, 500);
    const row = await this.prisma.$transaction(async (tx) => {
      const r = await tx.supportInvitation.create({
        data: { tenantId: customer.tenantId, customerId, createdById: actor.userId, tokenHash, contactName, note, expiresAt, createdAt: now },
        select: { id: true, tenantId: true, customerId: true },
      });
      try {
        await tx.activityLog.create({
          data: this.audit.entry(this.entry(r, 'SUPPORT_INVITATION_CREATED', {
            actorId: actor.userId, ip: actor.ip, meta: { expiresInMinutes: minutes, expiresAt: expiresAt.toISOString(), stepUp: freshMethod ?? null },
          })),
        });
      } catch {
        throw new ServiceUnavailableException(AUDIT_FAILED);
      }
      return r;
    });

    // The token is in the answer once, and nowhere else: not the row, not the
    // audit, not a log line. The path carries it in the fragment, which a
    // browser never sends to a server, so it is in no access log or Referer.
    return { id: row.id, token, path: `/support/invite#${token}`, expiresAt, expiresInMinutes: minutes };
  }

  /** The caller's invitations; a Business Owner (or Platform Admin) sees every one in the customer. */
  async list(actor: ActorContext, businessId?: string) {
    const scope = this.acl.businessWhere(actor, businessId);
    const mineOnly = !this.acl.isBusinessOwner(actor);
    const now = Date.now();
    const rows = await this.prisma.supportInvitation.findMany({
      where: { ...scope, ...(mineOnly ? { createdById: actor.userId } : {}) },
      orderBy: { createdAt: 'desc' },
      take: 50,
      select: {
        ...ROW_SELECT,
        revokedById: true, revokeReason: true, revokeTrigger: true,
        createdBy: { select: { firstName: true, lastName: true, email: true } },
        customer: { select: { name: true } },
      },
    });
    const names = await this.revokerNames(actor, rows);
    return rows.map((r) => {
      const status = effectiveStatus(r, now);
      // 0.246.1 (§245): why, by whom and when, from the row itself. A row
      // revoked before 0.246.1 has no reason and reads Revoked, nothing more.
      const reason = (REVOKE_REASONS as readonly string[]).includes(r.revokeReason ?? '') ? r.revokeReason : null;
      const makerName = displayName(r.createdBy);
      const by = r.status === 'REVOKED'
        ? revokerFor({ revokedById: r.revokedById, reason, viewerId: actor.userId, makerId: r.createdById, makerName, visibleName: r.revokedById ? names.get(`${r.revokedById}:${r.customerId}`) ?? null : null })
        : null;
      const revocation = r.status === 'REVOKED'
        ? { reason, trigger: reason ? r.revokeTrigger : null, reasonText: revokeReasonText(reason, r.revokeTrigger), by, at: r.revokedAt }
        : null;
      return {
        id: r.id, status, customerId: r.customerId, customerName: r.customer.name,
        createdBy: { id: r.createdById, name: makerName, email: r.createdBy.email },
        contactName: r.contactName, note: r.note, createdAt: r.createdAt, expiresAt: r.expiresAt,
        openedAt: r.openedAt, usedAt: r.usedAt, revokedAt: r.revokedAt, expiredAt: r.expiredAt, rustdeskId: r.rustdeskId,
        sessionId: r.sessionId, revocation,
        canConnect: connectRefusal(r, actor.userId, now) === null,
        canRevoke: (LIVE_STATUSES.includes(status) || status === 'USED') && (r.createdById === actor.userId || this.acl.isBusinessOwner(actor)),
      };
    });
  }

  /**
   * The names of the people who revoked listed invitations that this viewer
   * may see, keyed `userId:customerId` (0.246.1, §245). One query, bounded by
   * the list's 50 rows. A Platform Admin sees everyone; otherwise only with
   * users:view and only someone who is a member of that invitation's business,
   * the people GET /users lists for it. The viewer and the maker are named
   * without asking (revokerFor). Everyone else stays "an administrator".
   */
  private async revokerNames(
    actor: ActorContext, rows: { status: string; revokedById: string | null; createdById: string; customerId: string }[],
  ): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.USERS_VIEW)) return out;
    const wanted = rows.filter((r) => r.status === 'REVOKED' && r.revokedById && r.revokedById !== actor.userId && r.revokedById !== r.createdById);
    if (!wanted.length) return out;
    const ids = [...new Set(wanted.map((r) => r.revokedById!))];
    const customerIds = [...new Set(wanted.map((r) => r.customerId))];
    const users = await this.prisma.user.findMany({
      where: { id: { in: ids } },
      select: { id: true, firstName: true, lastName: true, email: true, memberships: { where: { customerId: { in: customerIds } }, select: { customerId: true } } },
    });
    const byId = new Map(users.map((u) => [u.id, u]));
    for (const r of wanted) {
      const u = byId.get(r.revokedById!);
      if (!u) continue;
      if (!actor.isPlatformAdmin && !u.memberships.some((m) => m.customerId === r.customerId)) continue;
      const name = [u.firstName, u.lastName].map((x) => (x ?? '').trim()).filter(Boolean).join(' ') || u.email;
      out.set(`${r.revokedById}:${r.customerId}`, name);
    }
    return out;
  }

  private async inScope(actor: ActorContext, id: string): Promise<Row> {
    const row = await this.prisma.supportInvitation.findFirst({ where: { id, ...this.acl.businessWhere(actor) }, select: ROW_SELECT });
    if (!row) throw new NotFoundException('Invitation not found');
    return row;
  }

  /** The technician who made it, or a Business Owner of its customer. Revoking never asks for a fresh confirmation. */
  async revoke(actor: ActorContext, id: string) {
    const row = await this.inScope(actor, id);
    if (row.createdById !== actor.userId && !this.acl.isBusinessOwner(actor)) throw new ForbiddenException('That is not your invitation');
    const now = new Date();
    const s = effectiveStatus(row, now.getTime());
    if (s === 'EXPIRED' && row.status !== 'EXPIRED') await this.expire(row, 'technician', now);
    if (s !== 'CREATED' && s !== 'OPENED' && s !== 'USED') throw new ConflictException({ code: 'INVITATION_CLOSED', message: `This invitation is already ${s.toLowerCase()}.` });
    const ok = await this.step(
      // A link still live must still be in date; a used one stays revocable, which ends its connect window.
      { id: row.id, OR: [{ status: { in: [...LIVE_STATUSES] }, expiresAt: { gt: now } }, { status: 'USED' }] },
      // 0.246.1 (§245): the reason on the row, with the status, in the audit row's transaction.
      { status: 'REVOKED', revokedAt: now, revokedById: actor.userId },
      this.entry(row, 'SUPPORT_INVITATION_REVOKED', { actorId: actor.userId, ip: actor.ip, meta: { from: s, reason: 'manual' } }),
      { revokeReason: 'manual', revokeTrigger: null },
    );
    if (!ok) throw new ConflictException({ code: 'INVITATION_CLOSED', message: 'This invitation changed meanwhile. Refresh and try again.' });
    return { id: row.id, status: 'REVOKED' as InvitationStatus };
  }

  /**
   * Connect with the ID the person sent: the normal Quick Connect path
   * (QuickConnectService.connectInvitation), for the technician who made the
   * invitation, within an hour of the person sending it.
   */
  async connect(actor: ActorContext, id: string, password?: string | null) {
    const row = await this.inScope(actor, id);
    const why = connectRefusal(row, actor.userId, Date.now());
    if (why === 'not_yours') throw new ForbiddenException('Only the technician who made this invitation can connect with it.');
    if (why === 'not_used') throw new ConflictException({ code: 'INVITATION_NOT_USED', message: 'The person has not sent their RustDesk ID through this invitation yet.' });
    if (why === 'window_passed') throw new ConflictException({ code: 'INVITATION_WINDOW_PASSED', message: 'It is more than an hour since the person sent their ID. Send a new invitation.' });
    const r = await this.quickConnect.connectInvitation(actor, {
      id: row.id, tenantId: row.tenantId, customerId: row.customerId, rustdeskId: row.rustdeskId!, contactName: row.contactName,
    }, password);
    await this.prisma.supportInvitation.update({ where: { id: row.id }, data: { sessionId: r.sessionId } });
    return r;
  }

  // ── The person's side (public, by token) ─────────────────────────────────

  /** The row a token names, compared again in constant time; null when none. */
  private async byToken(token: unknown) {
    if (!tokenShapeOk(token)) return null;
    const hash = hashInvitationToken(token);
    const row = await this.prisma.supportInvitation.findUnique({
      where: { tokenHash: hash },
      select: {
        ...ROW_SELECT,
        createdBy: { select: { firstName: true, lastName: true, status: true } },
        customer: { select: { name: true, isActive: true, quickConnectEnabled: true } },
        tenant: { select: { name: true, branding: { select: { portalTitle: true, logoUrl: true, accentColor: true, supportEmail: true, supportPhone: true } } } },
      },
    });
    if (!row || !digestsEqual(row.tokenHash, hash)) return null;
    return row;
  }

  /**
   * Refuse a link that does not work, with one answer for every reason. A
   * known link's refusal is audited with its reason; an unknown token has no
   * customer to record it against and writes nothing.
   */
  private async refuseOrPass(
    row: Awaited<ReturnType<SupportInvitationsService['byToken']>>, step: 'open' | 'accept', ip: string | undefined, now: Date,
  ): Promise<NonNullable<typeof row>> {
    if (!row) throw new GoneException(GONE);
    let reason: string | null = publicRefusal(row, now.getTime());
    if (reason === 'expired' && row.status !== 'EXPIRED') await this.expire(row, step, now);
    if (!reason) {
      const settings = await this.platformSettings.get();
      // Fail closed: the switches that let the technician make it, and the
      // technician still an active account. A link whose technician cannot
      // act on it shows the person nothing to act on.
      if (!settings.quickConnectEnabled || !row.customer.isActive || !row.customer.quickConnectEnabled || row.createdBy.status !== 'ACTIVE') reason = 'unavailable';
      // 0.244.1 (§241): and still able to make it there. A maker removed from
      // the customer, moved, unassigned or without Quick Connect leaves a
      // link nobody could connect with; it takes no one's ID, whichever path
      // took the access away and whether or not that path said so.
      else if (!(await this.makerMayStillInvite(row))) reason = 'unavailable';
    }
    if (reason) {
      await this.audit.log(this.entry(row, 'SUPPORT_INVITATION_REFUSED', { ip, meta: { step, reason } }));
      throw new GoneException(GONE);
    }
    return row;
  }

  /** The person opens the link: who is asking, what happens, and the download. The first open is recorded. */
  async publicOpen(token: unknown, ip?: string) {
    const now = new Date();
    const row = await this.refuseOrPass(await this.byToken(token), 'open', ip, now);
    if (row.status === 'CREATED') {
      await this.step(
        { id: row.id, status: 'CREATED', expiresAt: { gt: now } },
        { status: 'OPENED', openedAt: now },
        this.entry(row, 'SUPPORT_INVITATION_OPENED', { ip }),
      );
    }
    const relay = await this.rustdesk.serverConfig().catch(() => null);
    const configured = !!relay?.key;
    const branding = publicBranding(row.tenant.branding ?? null);
    return {
      technician: displayName(row.createdBy),
      organization: row.tenant.branding?.portalTitle || row.tenant.name,
      customerName: row.customer.name,
      expiresAt: row.expiresAt,
      // The same preconfigured client as /quick. The relay's host and public
      // key are public by design (GET /public/rustdesk-config serves them);
      // no password, token or secret of any kind is here.
      configured,
      downloads: configured ? await this.platformSettings.availableClients() : [],
      relay: configured ? { host: relay!.host, key: relay!.key } : null,
      branding,
    };
  }

  /**
   * The person sends their RustDesk ID, having confirmed they understand
   * what will happen. This uses the link: one conditional update from a live,
   * in-date state, so two submissions race to one winner and the second is
   * refused like any used link.
   */
  async publicAccept(token: unknown, body: { rustdeskId?: unknown; acknowledged?: unknown }, ip?: string) {
    // The person's confirmation and their ID are checked before the link is
    // touched, so a mistyped ID does not use it up.
    if (body?.acknowledged !== true) {
      throw new BadRequestException({ code: 'INVITATION_ACK_REQUIRED', message: 'Tick the box to confirm you understand what will happen.' });
    }
    const rustdeskId = normaliseRustdeskId(body?.rustdeskId);
    if (!rustdeskId) {
      throw new BadRequestException({ code: 'INVITATION_ID_INVALID', message: 'Enter the ID RustDesk shows: a number of 6 to 16 digits.' });
    }
    const now = new Date();
    const row = await this.refuseOrPass(await this.byToken(token), 'accept', ip, now);
    const ok = await this.step(
      { id: row.id, status: { in: [...LIVE_STATUSES] }, expiresAt: { gt: now } },
      { status: 'USED', usedAt: now, rustdeskId, openedAt: row.openedAt ?? now },
      this.entry(row, 'SUPPORT_INVITATION_USED', { ip, meta: { rustdeskId, acknowledged: true } }),
    );
    if (!ok) {
      await this.audit.log(this.entry(row, 'SUPPORT_INVITATION_REFUSED', { ip, meta: { step: 'accept', reason: 'used' } }));
      throw new GoneException(GONE);
    }
    return { accepted: true, technician: displayName(row.createdBy) };
  }

  // ── Sweep ────────────────────────────────────────────────────────────────

  /** Expire what is past its time (each with its row) and delete rows older than 30 days; audit rows stay. */
  async sweep(now = new Date()) {
    const due = await this.prisma.supportInvitation.findMany({
      where: { status: { in: [...LIVE_STATUSES] }, expiresAt: { lte: now } },
      select: { id: true, tenantId: true, customerId: true }, take: 200,
    });
    let expired = 0;
    for (const r of due) if (await this.expire(r, 'sweep', now).catch(() => false)) expired++;
    const old = await this.prisma.supportInvitation.deleteMany({ where: { createdAt: { lt: new Date(now.getTime() - ROW_RETENTION_MS) } } });
    return { expired, deleted: old.count };
  }
}
