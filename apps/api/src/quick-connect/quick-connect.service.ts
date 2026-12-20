import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertAssigned } from '../common/unassigned';
import { AbuseGuardService } from '../security-controls/abuse-guard.service';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { SessionStatus } from '@prisma/client';
import { SupportRequestsService } from '../support-requests/support-requests.service';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PlatformSettingsService } from '../platform/platform-settings.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SessionEventsService } from '../sessions/session-events.service';
import { ContainmentService } from '../containment/containment.service';

/**
 * RustDesk IDs are 9-ish digits, usually shown grouped as "123 456 789".
 * Accept any grouping the person reads out, normalise to digits.
 */
const RUSTDESK_ID_RE = /^[0-9]{6,16}$/;

export interface QuickConnectRequest {
  rustdeskId: string;
  password: string;
  contactName?: string;
  issueDescription?: string;
  /** Validated by the controller: a request this technician holds. */
  supportRequestId?: string;
}

/**
 * Quick Connect — temporary support access to a machine that is NOT an
 * enrolled managed computer.
 *
 * The remote person runs the Quick Connect client, reads out the RustDesk ID
 * and password it displays, and an authorised Rem0te user types them in here.
 * That act of reading out the password IS the consent for the session.
 *
 * Three things must all be true before a connection is allowed:
 *
 *   1. the platform master switch is on
 *   2. Quick Connect is enabled for the caller's business
 *   3. the caller holds `support:quick_connect`
 *      (Business Owners hold it implicitly; Platform Admins always do)
 *
 * The password is never stored, never logged and never placed in a URL — it
 * is handed straight back to the caller's launcher and forgotten.
 */
@Injectable()
export class QuickConnectService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly platformSettings: PlatformSettingsService,
    private readonly sessionEvents: SessionEventsService,
    private readonly supportRequests: SupportRequestsService,
    private readonly policy: AccessPolicyService,
    private readonly abuse: AbuseGuardService,
    private readonly containment: ContainmentService,
  ) {}

  /**
   * Quick Connect launches count against the same fleet limits as every
   * other launch (no computer id — an ad-hoc target — but the business and
   * the launch itself do count), and a paused identity gets none.
   */
  async admitLaunch(actor: ActorContext, entryPoint: 'ui' | 'launcher') {
    // v0.28: ad-hoc connections stop under a global pause or a suspension of this business.
    await this.containment.assertOpen('remote', actor.businessId);
    const r = await this.abuse.admit({
      identity: `user:${actor.userId}`, tier: this.policy.tierFor(actor, null), kind: 'LAUNCH',
      endpointId: null, customerId: actor.businessId, entryPoint,
    });
    if (!r.ok) throw new ForbiddenException({ code: r.reason.toUpperCase(), message: r.message });
  }

  // ── Availability ──────────────────────────────────────────────────────────

  /**
   * Why Quick Connect is or isn't available to this caller. The UI renders
   * the reason instead of an unexplained disabled button.
   */
  async status(actor: ActorContext) {
    const settings = await this.platformSettings.get();
    const platformEnabled = settings.quickConnectEnabled;

    let businessEnabled = true;
    let businessName: string | null = null;
    if (actor.businessId) {
      const business = await this.prisma.customer.findUnique({
        where: { id: actor.businessId },
        select: { name: true, quickConnectEnabled: true, isActive: true },
      });
      businessEnabled = !!business?.quickConnectEnabled && !!business?.isActive;
      businessName = business?.name ?? null;
    }

    const hasCapability = this.acl.can(actor, CAP.QUICK_CONNECT);
    const canUse = platformEnabled && businessEnabled && hasCapability;

    let reason: string | null = null;
    if (!platformEnabled) reason = 'Quick Connect is turned off for this Rem0te platform.';
    else if (!businessEnabled) reason = 'Quick Connect is turned off for your business.';
    else if (!hasCapability) reason = 'You do not have the Use Quick Connect permission.';

    return {
      platformEnabled,
      businessEnabled,
      hasCapability,
      canUse,
      reason,
      businessName,
      downloads: platformEnabled ? await this.platformSettings.availableClients() : [],
    };
  }

  /** Throws with the specific reason rather than a generic 403. */
  async assertUsable(actor: ActorContext) {
    const status = await this.status(actor);
    if (!status.canUse) {
      await this.audit.log({
        tenantId: actor.tenantId ?? undefined,
        customerId: actor.businessId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'QUICK_CONNECT_DENIED',
        resource: 'quick_connect',
        meta: {
          platformEnabled: status.platformEnabled,
          businessEnabled: status.businessEnabled,
          hasCapability: status.hasCapability,
        },
      });
      throw new ForbiddenException(status.reason ?? 'Quick Connect is not available');
    }
    return status;
  }

  /**
   * 0.57 (§70): Quick Connect is for a stranger's machine, not a way round
   * the unassigned pool. A Remote ID that belongs to a pooled computer is
   * refused, here and on the launcher's ad-hoc path; it is adopted first.
   */
  async refusePooled(rustdeskId: string): Promise<void> {
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { rustdeskId }, select: { endpoint: { select: { customerId: true, tenantId: true } } },
    });
    if (node?.endpoint) assertAssigned(node.endpoint);
  }

  // ── Connect ───────────────────────────────────────────────────────────────

  /** Start a Quick Connect session from an ID and password the person read out. */
  async connect(actor: ActorContext, dto: QuickConnectRequest) {
    await this.assertUsable(actor);
    await this.admitLaunch(actor, 'ui');

    const rustdeskId = dto.rustdeskId.replace(/[\s-]/g, '');
    if (!RUSTDESK_ID_RE.test(rustdeskId)) {
      throw new BadRequestException('That does not look like a Remote ID. It should be the 9-digit number shown by the Quick Connect client.');
    }
    await this.refusePooled(rustdeskId);
    if (!dto.password || dto.password.length < 4 || dto.password.length > 128) {
      throw new BadRequestException('Enter the password shown by the Quick Connect client.');
    }

    if (!actor.tenantId) throw new BadRequestException('No platform context');

    // A request id is only accepted from the technician who claimed it, in
    // this business; a stray or guessed id never attaches a session to
    // someone else's request.
    const supportRequestId = dto.supportRequestId
      ? await this.supportRequests.forQuickConnect(actor, dto.supportRequestId)
      : null;

    return this.startSession(actor, {
      tenantId: actor.tenantId, customerId: actor.businessId, rustdeskId, password: dto.password,
      contactName: dto.contactName ?? null, issueDescription: dto.issueDescription ?? null, supportRequestId,
    });
  }

  /**
   * 0.241 (§237): whether Quick Connect is usable for this caller in the
   * named customer: the platform switch, that customer's switch (and that it
   * is active), and the capability. An invitation is made, and connected
   * with, in one customer, which for a Platform Admin is not their own.
   * Returns the reason it is not, or null.
   */
  async refusalIn(actor: ActorContext, customerId: string): Promise<string | null> {
    const settings = await this.platformSettings.get();
    if (!settings.quickConnectEnabled) return 'Quick Connect is turned off for this Rem0te platform.';
    const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { quickConnectEnabled: true, isActive: true } });
    if (!c?.isActive || !c.quickConnectEnabled) return 'Quick Connect is turned off for this customer.';
    if (!this.acl.can(actor, CAP.QUICK_CONNECT)) return 'You do not have the Use Quick Connect permission.';
    return null;
  }

  /**
   * 0.241 (§237): connect to the ID a person sent back through a support
   * invitation. The invitation service has already checked it is the
   * caller's, used, and inside its connect window. The same launch admission
   * (containment, the fleet limits) and the same pooled-ID refusal as typed
   * Quick Connect. The password is optional here: RustDesk on the person's
   * screen asks them to accept the connection, and that, not anything Rem0te
   * holds, is what lets the technician in. When the person reads the
   * password out instead, it is relayed to the caller's launcher exactly as
   * typed Quick Connect relays it, never stored.
   */
  async connectInvitation(actor: ActorContext, inv: { id: string; tenantId: string; customerId: string; rustdeskId: string; contactName: string | null }, password?: string | null) {
    const why = await this.refusalIn(actor, inv.customerId);
    if (why) throw new ForbiddenException(why);
    await this.containment.assertOpen('remote', inv.customerId);
    const r = await this.abuse.admit({
      identity: `user:${actor.userId}`, tier: this.policy.tierFor(actor, null), kind: 'LAUNCH',
      endpointId: null, customerId: inv.customerId, entryPoint: 'ui',
    });
    if (!r.ok) throw new ForbiddenException({ code: r.reason.toUpperCase(), message: r.message });
    await this.refusePooled(inv.rustdeskId);
    if (password !== undefined && password !== null && password !== '' && (password.length < 4 || password.length > 128)) {
      throw new BadRequestException('Enter the password shown by the Quick Connect client, or leave it empty for the person to accept on their screen.');
    }
    return this.startSession(actor, {
      tenantId: inv.tenantId, customerId: inv.customerId, rustdeskId: inv.rustdeskId, password: password || null,
      contactName: inv.contactName, issueDescription: null, supportRequestId: null, invitationId: inv.id,
    });
  }

  /**
   * The session record and its audit row; shared by typed Quick Connect and
   * an invitation's Connect.
   *
   * No Endpoint row is created and nothing is enrolled — this is deliberately
   * a session record and nothing more, so a support call can never quietly
   * turn a stranger's machine into a permanently managed device.
   */
  private async startSession(actor: ActorContext, s: {
    tenantId: string; customerId: string | null; rustdeskId: string; password: string | null;
    contactName: string | null; issueDescription: string | null; supportRequestId: string | null; invitationId?: string;
  }) {
    const session = await this.prisma.supportSession.create({
      data: {
        tenantId: s.tenantId,
        customerId: s.customerId,
        technicianId: actor.userId,
        endpointId: null,
        isAdHoc: true,
        adHocRustdeskId: s.rustdeskId,
        contactName: s.contactName,
        issueDescription: s.issueDescription,
        // A launch request, not a connection: Quick Connect machines have no
        // Rem0te agent, so nothing on the remote side can confirm one. Only
        // the technician's own report ("connected") can, and it is labelled
        // as theirs.
        status: SessionStatus.LAUNCH_REQUESTED,
        launchRequestedAt: new Date(),
        statusSource: 'server',
        statusChangedAt: new Date(),
        timingQuality: 'UNKNOWN',
        supportRequestId: s.supportRequestId,
        events: { create: { event: 'launch_requested', source: 'server', dedupeKey: 'server:launch' } },
      },
      select: { id: true, createdAt: true },
    });

    // The remote ID is recorded; the password never is.
    await this.audit.log({
      tenantId: s.tenantId,
      customerId: s.customerId ?? undefined,
      actorId: actor.userId,
      actorIp: actor.ip,
      action: 'QUICK_CONNECT_INITIATED',
      resource: 'support_session',
      resourceId: session.id,
      meta: { rustdeskId: s.rustdeskId, result: 'connected', ...(s.invitationId ? { invitationId: s.invitationId, passwordGiven: !!s.password } : {}) },
    });

    return {
      sessionId: session.id,
      rustdeskId: s.rustdeskId,
      // Passed straight through to the caller's own launcher. Not persisted.
      password: s.password,
      launchUri: `rustdesk://connection/new/${s.rustdeskId}`,
      startedAt: session.createdAt,
    };
  }

  /** Record that a Quick Connect session finished. */
  async end(actor: ActorContext, sessionId: string, result: 'completed' | 'failed' | 'cancelled' = 'completed') {
    const scope = this.acl.resolveScope(actor);

    const session = await this.prisma.supportSession.findFirst({
      where: {
        id: sessionId,
        isAdHoc: true,
        ...(scope ? { customerId: scope } : {}),
      },
      select: { id: true, tenantId: true, customerId: true, technicianId: true, startedAt: true, adHocRustdeskId: true, status: true },
    });
    if (!session) throw new NotFoundException('Session not found');

    // A Business User may only close their own session; owners and admins may
    // close any session in scope.
    if (!this.acl.isBusinessOwner(actor) && session.technicianId !== actor.userId) {
      throw new ForbiddenException('That is not your session');
    }

    // Through the state machine like every other session: a "completed"
    // here is the technician's report, so no duration is computed from the
    // launch time (it used to be, which put the time spent reading out an ID
    // and password into the average session length).
    const type = result === 'completed' ? 'technician_completed' : result === 'failed' ? 'technician_failed' : 'technician_canceled';
    // A second (or racing) end does not overwrite the first outcome: it is
    // refused, writes nothing, and answers 409.
    const r = await this.sessionEvents.record(sessionId, { type, source: 'technician', receivedAt: new Date() }, {
      actorId: actor.userId, dedupeKey: `technician:${type}`, requireApplied: true,
    });
    if (!r.applied) throw new ConflictException('Session is already closed');
    const updated = await this.prisma.supportSession.findUniqueOrThrow({
      where: { id: sessionId },
      select: { id: true, status: true, duration: true, completedAt: true, timingQuality: true },
    });
    const duration = updated.duration;

    await this.audit.log({
      tenantId: session.tenantId,
      customerId: session.customerId ?? undefined,
      actorId: actor.userId,
      actorIp: actor.ip,
      action: 'QUICK_CONNECT_ENDED',
      resource: 'support_session',
      resourceId: sessionId,
      meta: { rustdeskId: session.adHocRustdeskId, result, durationSeconds: duration },
    });

    return updated;
  }

  /** Quick Connect history, scoped to the caller's business. */
  async listSessions(actor: ActorContext, opts: { businessId?: string; page?: number; limit?: number } = {}) {
    const scope = this.acl.resolveScope(actor, opts.businessId);
    const page = opts.page ?? 1;
    const limit = Math.min(opts.limit ?? 25, 100);

    const where = {
      isAdHoc: true,
      ...(scope ? { customerId: scope } : {}),
      // A Business User without history rights sees only their own sessions.
      ...(this.acl.isBusinessOwner(actor) || this.acl.can(actor, CAP.HISTORY_VIEW)
        ? {}
        : { technicianId: actor.userId }),
    };

    const [sessions, total] = await Promise.all([
      this.prisma.supportSession.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
        select: {
          id: true, adHocRustdeskId: true, status: true, contactName: true,
          issueDescription: true, startedAt: true, completedAt: true, duration: true,
          createdAt: true,
          technician: { select: { id: true, email: true, firstName: true, lastName: true } },
          customer: { select: { id: true, name: true } },
        },
      }),
      this.prisma.supportSession.count({ where }),
    ]);

    return { sessions, total, page, limit, pages: Math.ceil(total / limit) };
  }
}
