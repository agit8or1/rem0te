import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit, Optional } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { EndpointsService } from '../endpoints/endpoints.service';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { ENTITY_ID_RE, GRANT_ID_RE } from './grant';
import { MsaService } from './msa.service';
import { MsaGrantService } from './msa-grant.service';
import { msaGrantsEnabled, MSA_NOT_ENABLED } from './msa-grants-flag';
import { CONNECT_APPLY_TIMEOUT_MS, LIVE_GRANT_STATES, MIN_SESSION_AGENT, POLLING_FRESH_MS } from './managed';
import { compareVersion } from './readiness';
import { MANAGED_LAUNCH_MODES, managedGrantTerms, type ManagedLaunchMode } from './connect-terms';
import { sessionTimeline } from './session-timeline';
import { AccessRevocationEvents, type AccessRevokedEvent, type RevocationTrigger } from '../offboarding/access-revocation-events';
import { SessionTermsEvents, type SessionTermsNarrowedEvent } from '../security-controls/session-narrowing';
import { liveTermsVerdict, type FreshLaunch } from './live-terms';

/** At most this many grants in one bulk revoke, and this many computers in a scope revoke. */
export const BULK_REVOKE_MAX = 100;
export const SCOPE_REVOKE_COMPUTERS_MAX = 500;
const LIST_SESSIONS = 50;
/** 0.235 (§229): how often the sweep looks for temporary grants that lapsed under a live session. */
export const TERMS_SWEEP_MS = 60_000;

const GRANT_SELECT = {
  id: true, endpointId: true, businessId: true, technicianId: true, source: true, launchMode: true, mode: true, permissions: true,
  consent: true, maxMinutes: true, idleMinutes: true, state: true, createdAt: true, notAfter: true, deliveredAt: true, receivedAt: true,
  appliedAt: true, launchedAt: true, revealedAt: true, connectedAt: true, endedAt: true, revokedAt: true, revokeReason: true, outcome: true,
} as const;
type GrantRow = {
  id: string; endpointId: string; businessId: string; technicianId: string; source: string; launchMode: string | null; mode: string;
  permissions: unknown; consent: string; maxMinutes: number; idleMinutes: number; state: string; createdAt: Date; notAfter: Date;
  deliveredAt: Date | null; receivedAt: Date | null; appliedAt: Date | null; launchedAt: Date | null; revealedAt: Date | null;
  connectedAt: Date | null; endedAt: Date | null; revokedAt: Date | null; revokeReason: string | null; outcome: string | null;
};

/**
 * Managed Secure Access sessions (0.73, build step 5), behind MSA_GRANTS.
 * Every public method asserts the switch first.
 *
 * Connect on a verified managed computer goes through here and only here:
 * the ordinary launch decision (EndpointsService.authorizeConnect with
 * `managed: true`) decides whether, and how; connect-terms.ts turns that
 * into the grant's mode, permissions, consent and limits; MsaGrantService
 * signs it. The one-time password goes to the technician's Connect script
 * once the agent reported the grant applied, once. Nothing the technician
 * sends but the launch mode reaches the grant, and that mode is what the
 * policy decided on.
 *
 * Who may revoke (end) a session:
 *   - the technician it was issued to, their own, while they can still see
 *     the computer;
 *   - a Platform Admin, any session on a computer they can see;
 *   - a business's own Owner or Admin with Edit computers, any session on
 *     that business's computers (never a technician's preset, whatever its
 *     capabilities).
 * Revoking never asks for a fresh confirmation: it only reduces.
 */
@Injectable()
export class MsaSessionService implements OnModuleInit, OnModuleDestroy {
  private termsSweep: ReturnType<typeof setInterval> | null = null;
  /** `grantId|temporaryRequestId` pairs the expiry sweep has re-checked: each lapse is re-checked once per process. */
  private readonly lapsesChecked = new Set<string>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly endpoints: EndpointsService,
    private readonly policy: AccessPolicyService,
    private readonly msa: MsaService,
    private readonly grants: MsaGrantService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
    @Optional() private readonly narrowing?: SessionTermsEvents,
  ) {}

  /**
   * 0.207 (§201): when a person loses access (AccessRevokedEvent), their
   * live managed sessions on the computers they lost are revoked here,
   * reason `technician`, through MsaGrantService.revoke: the grants move to
   * `revoked` at once (nothing more is delivered or released) and a signed
   * revocation waits for the agent's next poll. A session counts as ended
   * only when the agent reports it (endedAt). From 0.228 its
   * MSA_SESSION_REVOKED row carries the trigger, the person and who caused
   * it (e2e-msa-revocation.mjs drives every trigger). Inside the MSA module and
   * listening, because nothing outside it may revoke a grant (§81–§83). Only
   * with MSA_GRANTS=on. A computer the person still reaches another way is
   * not revoked as a loss; from 0.235 (§229) its session is re-checked
   * against the launch policy instead (recheckLiveTerms), since the way
   * that is left may allow less.
   */
  onModuleInit() {
    this.revocations?.on('msa', (e) => this.revokeForLostAccess(e));
    // 0.235 (§229): the launch policy narrowed what a session may do.
    this.narrowing?.on('msa', (e) => this.recheckLiveTerms(e));
    // A temporary grant's expiry is a moment, not a request: nothing emits
    // it, so a sweep looks for the ones that lapsed under a live session.
    if (msaGrantsEnabled()) {
      this.termsSweep = setInterval(() => {
        this.recheckLapsedTemporary().catch((err) => new Logger('MsaSessions').warn(`Temporary grant expiry re-check failed: ${(err as Error).message?.slice(0, 200)}`));
      }, TERMS_SWEEP_MS);
      this.termsSweep.unref?.();
    }
  }

  onModuleDestroy() {
    if (this.termsSweep) clearInterval(this.termsSweep);
  }

  /**
   * 0.235 (§229, sec.live-session-policy-narrowing): the launch policy
   * narrowed (a temporary grant revoked or lapsed, a preset's session
   * permissions tightened, the platform or a customer's access policy
   * tightened, a computer made a protected class). Every live Connect grant
   * in the event's scope is re-checked with the decision Connect itself
   * makes: AccessPolicyService.evaluateLaunch for the technician as they are
   * now and the launch mode the grant was issued for, then managedGrantTerms.
   * One whose terms exceed what a fresh launch would get (live-terms.ts) is
   * revoked through MsaGrantService.revoke, reason `technician`, its
   * MSA_SESSION_REVOKED row naming the trigger, the person and who caused it,
   * exactly as a loss of access is (§201). It counts as ended only when the
   * agent reports it (endedAt). A session that still fits is not touched.
   * Only with MSA_GRANTS=on.
   */
  async recheckLiveTerms(e: Omit<SessionTermsNarrowedEvent, 'trigger'> & { trigger: SessionTermsNarrowedEvent['trigger'] | RevocationTrigger }, now = Date.now()): Promise<{ checked: number; revoked: number; computers: number }> {
    if (!msaGrantsEnabled()) return { checked: 0, revoked: 0, computers: 0 };
    const rows = await this.prisma.msaGrant.findMany({
      where: {
        source: 'connect', launchMode: { not: null }, state: { in: [...LIVE_GRANT_STATES] },
        ...(e.customerId ? { businessId: e.customerId } : {}),
        ...(e.endpointIds?.length ? { endpointId: { in: e.endpointIds } } : {}),
        ...(e.userIds?.length ? { technicianId: { in: e.userIds } } : {}),
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: SCOPE_REVOKE_COMPUTERS_MAX,
      select: { id: true, endpointId: true, technicianId: true, launchMode: true, mode: true, permissions: true, consent: true, maxMinutes: true },
    });
    if (rows.length === SCOPE_REVOKE_COMPUTERS_MAX) new Logger('MsaSessions').warn(`${e.trigger}: more than ${SCOPE_REVOKE_COMPUTERS_MAX} live managed sessions in scope; the oldest ${SCOPE_REVOKE_COMPUTERS_MAX} were re-checked`);
    let revoked = 0, computers = 0;
    let failed: unknown = null;
    for (const g of rows) {
      // One session's failure never leaves the rest of the scope unchecked; the first is rethrown after the pass.
      try {
        const v = await this.liveVerdict(g);
        if (!v?.exceeds) continue;
        // 0.303 (§201): and which terms it exceeded, closed names only.
        const cause = { trigger: e.trigger, subjectUserId: g.technicianId, causedById: e.actorId ?? null, exceeded: v.terms, launchRefusal: v.launchRefusal };
        const n = (await this.grants.revoke(null, g.endpointId, { grantIds: [g.id], reason: 'technician', cause }, now)).revoked;
        revoked += n;
        if (n) {
          computers++;
          new Logger('MsaSessions').log(`${e.trigger}: managed session ${g.id} exceeded the narrowed launch policy (${v.why.join('; ')}), revoked; it ends when its agent reports it`);
        }
      } catch (err) {
        failed ??= err;
      }
    }
    if (failed) throw failed;
    return { checked: rows.length, revoked, computers };
  }

  /** What a fresh Connect would get now, against what the live grant holds. Null when the computer or person is gone (reach, §201). */
  private async liveVerdict(g: { endpointId: string; technicianId: string; launchMode: string | null; mode: string; permissions: unknown; consent: string; maxMinutes: number }) {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: g.endpointId }, select: { id: true, tenantId: true, customerId: true, deviceClass: true, sessionEnforcement: true, accessMode: true },
    });
    if (!ep?.tenantId || !g.launchMode || !MANAGED_LAUNCH_MODES.includes(g.launchMode as ManagedLaunchMode)) return null;
    const actor = await this.endpoints.liveActor(g.technicianId, ep.tenantId, ep.customerId);
    if (!actor) return null;
    const mode = g.launchMode as ManagedLaunchMode;
    const d = await this.policy.evaluateLaunch(actor, ep, mode, { via: 'browser', managed: true });
    let fresh: FreshLaunch;
    if (!d.ok) fresh = { ok: false, reason: d.reason };
    else {
      const facts = await this.policy.managedTermsFacts(actor, ep);
      fresh = { ok: true, terms: managedGrantTerms({ mode, path: d.path, maxSessionMinutes: d.maxSessionMinutes, ...facts }) };
    }
    return liveTermsVerdict(g, fresh);
  }

  /**
   * 0.235 (§229): a temporary CONTROL grant or protected-class exception that
   * lapsed while a session it may have opened is live. Each live Connect
   * grant whose technician had one on that computer expire after the session
   * was issued is re-checked once (trigger `temporary_grant_expired`, caused
   * by no person). A revoked one is not here: revoking emits its own event.
   */
  async recheckLapsedTemporary(now = Date.now()): Promise<{ checked: number; revoked: number }> {
    if (!msaGrantsEnabled()) return { checked: 0, revoked: 0 };
    const live = await this.prisma.msaGrant.findMany({
      where: { source: 'connect', launchMode: { not: null }, state: { in: [...LIVE_GRANT_STATES] } },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: SCOPE_REVOKE_COMPUTERS_MAX,
      select: { id: true, endpointId: true, technicianId: true, businessId: true, createdAt: true },
    });
    const stillLive = new Set(live.map((g) => g.id));
    for (const k of [...this.lapsesChecked]) if (!stillLive.has(k.split('|')[0])) this.lapsesChecked.delete(k);
    let checked = 0, revoked = 0;
    for (const g of live) {
      const lapsed = await this.prisma.temporaryAccessRequest.findMany({
        where: {
          userId: g.technicianId, endpointId: g.endpointId, mode: { in: ['CONTROL', 'PROTECTED_EXCEPTION'] }, status: 'APPROVED',
          activatedAt: { not: null }, expiresAt: { lte: new Date(now), gt: g.createdAt },
        },
        select: { id: true }, take: 20,
      });
      const fresh = lapsed.filter((t) => !this.lapsesChecked.has(`${g.id}|${t.id}`));
      if (!fresh.length) continue;
      checked++;
      const r = await this.recheckLiveTerms({ trigger: 'temporary_grant_expired', customerId: g.businessId, endpointIds: [g.endpointId], userIds: [g.technicianId], actorId: null }, now);
      revoked += r.revoked;
      for (const t of fresh) this.lapsesChecked.add(`${g.id}|${t.id}`);
    }
    return { checked, revoked };
  }

  async revokeForLostAccess(e: AccessRevokedEvent): Promise<{ revoked: number; computers: number }> {
    if (!msaGrantsEnabled()) return { revoked: 0, computers: 0 };
    const rows = await this.prisma.msaGrant.findMany({
      where: {
        technicianId: e.userId, state: { in: [...LIVE_GRANT_STATES] },
        ...(e.customerId ? { businessId: e.customerId } : {}),
        ...(e.endpointIds?.length ? { endpointId: { in: e.endpointIds } } : {}),
      },
      distinct: ['endpointId'], select: { endpointId: true }, take: SCOPE_REVOKE_COMPUTERS_MAX,
    });
    let revoked = 0, computers = 0;
    for (const r of rows) {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: r.endpointId }, select: { id: true, tenantId: true, customerId: true, accessMode: true, status: true } });
      if (ep && await this.personStillReaches(e.userId, ep)) {
        // 0.235 (§229): still reaches it, but perhaps on narrower terms (a
        // control session from a custom assignment that went, with only a
        // preset left). Re-checked as any narrowing is, under this trigger.
        const t = await this.recheckLiveTerms({ trigger: e.trigger, customerId: ep.customerId, endpointIds: [ep.id], userIds: [e.userId], actorId: e.actorId ?? null });
        revoked += t.revoked;
        if (t.revoked) computers++;
        continue;
      }
      // 0.228: the audit row says which loss of access did it, whose, and who caused it.
      const cause = { trigger: e.trigger, subjectUserId: e.userId, causedById: e.actorId ?? null };
      const n = (await this.grants.revoke(null, r.endpointId, { technicianId: e.userId, reason: 'technician', cause })).revoked;
      revoked += n;
      if (n) computers++;
    }
    if (revoked) new Logger('MsaSessions').log(`${e.trigger}: ${revoked} managed session(s) revoked on ${computers} device(s); each ends when its agent reports it`);
    return { revoked, computers };
  }

  /**
   * Could this person still start a managed session here (0.230: the parts of
   * EndpointsService.authorizeConnect that are about who they are, not about
   * this moment's policy)? An archived computer: nobody, a Platform Admin
   * included. A member: computers:view (the route) and computers:connect,
   * on a computer they reach. A technician: computers:view from a grant on
   * this computer, and a grant on it that can start a session at all (a
   * preset, or a custom one with computers:connect). A launch-policy refusal
   * of the moment (a pause, a schedule hour, a mode) is not a loss of access.
   */
  private async personStillReaches(userId: string, ep: { id: string; tenantId: string | null; customerId: string | null; accessMode: string; status: string }) {
    if (!ep.tenantId || ep.status === 'ARCHIVED') return false;
    const actor = await this.endpoints.liveActor(userId, ep.tenantId, ep.customerId);
    if (!actor) return false;
    if (actor.isPlatformAdmin) return true;
    if (!ep.customerId || actor.businessId !== ep.customerId) return false;
    if (actor.technician) {
      const covering = actor.technician.sources.filter((s) => s.endpointIds === null || s.endpointIds.includes(ep.id));
      return covering.some((s) => !!s.presetPolicy || (!s.presetId && (s.capabilities as string[]).includes(CAP.COMPUTERS_CONNECT)))
        && this.acl.canReachEndpoint(actor, ep, new Date(), CAP.COMPUTERS_VIEW);
    }
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW) || !this.acl.can(actor, CAP.COMPUTERS_CONNECT)) return false;
    return this.acl.canReachEndpoint(actor, ep, new Date(), CAP.COMPUTERS_VIEW);
  }

  private assertEnabled() {
    if (!msaGrantsEnabled()) throw new NotFoundException({ code: MSA_NOT_ENABLED, message: 'Managed Secure Access grants are not enabled on this server.' });
  }

  /** A business's Owner/Admin with Edit computers on its own computer, or a Platform Admin. */
  private mayRevokeAny(actor: ActorContext, businessId: string | null): boolean {
    if (actor.isPlatformAdmin) return true;
    return !actor.technician && !!businessId && actor.businessId === businessId && this.acl.can(actor, CAP.COMPUTERS_EDIT);
  }

  private mayRevoke(actor: ActorContext, g: { technicianId: string; businessId: string }): boolean {
    return g.technicianId === actor.userId || this.mayRevokeAny(actor, g.businessId);
  }

  private async visible(actor: ActorContext, endpointId: string) {
    if (!ENTITY_ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [{ id: endpointId }, this.acl.endpointVisibilityWhere(actor)] },
      select: { id: true, tenantId: true, customerId: true, name: true, hostname: true, customer: { select: { name: true } } },
    });
    if (!ep) throw new NotFoundException('Computer not found');
    return ep;
  }

  private refusedOf(g: GrantRow) {
    if (g.state === 'revoked' && g.revokeReason === 'timeout') {
      return { code: 'MSA_APPLY_TIMEOUT', message: `The device's agent did not apply the session within ${CONNECT_APPLY_TIMEOUT_MS / 1000} seconds, so it was revoked. Nothing was handed over. Check that the device is online and try again.` };
    }
    if (g.state === 'failed') return { code: 'MSA_GRANT_FAILED', message: `The device's agent could not enforce the session (${g.outcome ?? 'failed'}); nothing weaker was substituted and nothing was handed over.` };
    if (g.state === 'expired') return { code: 'MSA_GRANT_EXPIRED', message: 'The device\'s agent did not collect the session within its five-minute start window.' };
    if (g.state === 'cancelled') return { code: 'MSA_GRANT_CANCELLED', message: 'The session was replaced or the device started rolling back before it was delivered.' };
    return undefined;
  }

  private async shape(actor: ActorContext, rows: GrantRow[], now: number) {
    const techIds = [...new Set(rows.map((r) => r.technicianId))];
    const users = techIds.length
      ? await this.prisma.user.findMany({ where: { id: { in: techIds } }, select: { id: true, email: true, firstName: true, lastName: true } })
      : [];
    const byId = new Map(users.map((u) => [u.id, { id: u.id, email: u.email, name: `${u.firstName} ${u.lastName}`.trim() }]));
    return rows.map((g) => {
      const timeline = sessionTimeline({ ...g }, now);
      const mine = g.technicianId === actor.userId;
      const refused = this.refusedOf(g);
      return {
        grantId: g.id, endpointId: g.endpointId, technicianId: g.technicianId, technician: byId.get(g.technicianId) ?? null,
        source: g.source, launchMode: g.launchMode, mode: g.mode, permissions: g.permissions, consent: g.consent,
        maxMinutes: g.maxMinutes, idleMinutes: g.idleMinutes, state: g.state, createdAt: g.createdAt,
        mine, ready: mine && g.source === 'connect' && g.state === 'applied' && !g.revealedAt && timeline.live,
        canRevoke: timeline.live && (LIVE_GRANT_STATES as readonly string[]).includes(g.state) && this.mayRevoke(actor, g),
        timeline, ...(refused ? { refused } : {}),
      };
    });
  }

  // ── Connect ───────────────────────────────────────────────────────────────

  /**
   * Connect to a verified managed computer through a grant. Refused, with a
   * reason, when the computer is not verified managed, its agent is too old
   * or not polling, another person has a session open on it, or the launch
   * policy says no. Never falls back to a Legacy password: there is none.
   */
  async connect(actor: ActorContext, endpointId: string, rawMode: unknown, now = Date.now()) {
    this.assertEnabled();
    const mode = (rawMode === undefined || rawMode === null || rawMode === '' ? 'control' : rawMode) as ManagedLaunchMode;
    if (!MANAGED_LAUNCH_MODES.includes(mode)) throw new BadRequestException({ code: 'MSA_MODE_INVALID', message: 'mode must be view_only, control or unattended.' });
    const ep = await this.visible(actor, endpointId);
    const row = await this.prisma.msaManagedComputer.findUnique({ where: { endpointId: ep.id }, select: { state: true, lastPollAt: true } });
    if (!row) throw new ConflictException({ code: 'MSA_NOT_MANAGED', message: 'This device is in Legacy mode: use the ordinary Connect.' });
    if (row.state === 'rollback_pending') throw new ConflictException({ code: 'MSA_ROLLBACK_PENDING', message: 'This device is rolling back to Legacy. Connect again once it has.' });
    if (row.state === 'enforcement_failure') throw new ConflictException({ code: 'MSA_ENFORCEMENT_FAILURE', message: 'The device\'s agent could not enforce Managed Secure Access. A Platform Admin must send a test grant that reads back, or roll it back to Legacy.' });
    if (row.state !== 'verified') throw new ConflictException({ code: 'MSA_NOT_VERIFIED', message: 'This device is Managed (pending): until a Platform Admin confirms it, use the ordinary Connect.' });
    const pr = await this.msa.preflightReadiness(ep.id, now);
    const v = compareVersion(pr?.agentVersion ?? null, MIN_SESSION_AGENT);
    if (v === null || v < 0) throw new ConflictException({ code: 'MSA_AGENT_TOO_OLD', message: `Connecting through a session grant needs the signed agent ${MIN_SESSION_AGENT} or later on the device.` });
    const polling = this.grants.isHeld(ep.id) || (!!row.lastPollAt && now - row.lastPollAt.getTime() <= POLLING_FRESH_MS);
    if (!polling) throw new ConflictException({ code: 'MSA_AGENT_NOT_POLLING', message: 'The device\'s agent is not collecting session grants right now (offline, or its poller is not running). Nothing was issued.' });

    // One person at a time: another technician's live session refuses; my
    // own earlier one is ended (revoked) by this new one.
    const live = await this.prisma.msaGrant.findMany({
      where: { endpointId: ep.id, state: { in: [...LIVE_GRANT_STATES] }, notAfter: { gte: new Date(now - 9 * 3_600_000) } },
      select: { ...GRANT_SELECT },
    });
    const stillLive = (await this.shape(actor, live, now)).filter((s) => s.timeline.live);
    const others = stillLive.filter((s) => !s.mine);
    if (others.length) throw new ConflictException({ code: 'MSA_SESSION_ACTIVE', message: `${others[0].technician?.name ?? 'Someone'} has a managed session open on this device. It must end (or be disconnected) first.` });

    const authz = await this.endpoints.canConnect(actor, ep.id, { mode, admit: 'ui', stage: 'connect', managed: true });
    if (!authz.ok) {
      if (authz.message) throw new ForbiddenException({ code: authz.reason.toUpperCase(), status: authz.status, message: authz.message });
      throw new NotFoundException('Computer not found');
    }
    const facts = await this.policy.managedTermsFacts(actor, ep);
    const path = authz.path as 'member' | 'legacy_assignment' | 'preset';
    const terms = managedGrantTerms({ mode, path, maxSessionMinutes: authz.maxSessionMinutes, ...facts });
    const mineLive = stillLive.filter((s) => s.mine).map((s) => s.grantId);
    if (mineLive.length) await this.grants.revoke(actor, ep.id, { grantIds: mineLive, reason: 'session' }, now);
    await this.audit.logOrFail({
      action: 'MSA_SESSION_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined,
      resource: 'endpoint', resourceId: ep.id, meta: { endpointId: ep.id, mode, path, grantMode: terms.mode, consent: terms.consent, maxMinutes: terms.maxMinutes },
    });
    const g = await this.grants.issueForConnect(actor, ep.id, mode, terms, now);
    const session = await this.grant(actor, g.grantId, now);
    return {
      grantId: g.grantId, endpointId: ep.id, mode: g.mode, permissions: g.permissions, consent: g.consent, maxMinutes: g.maxMinutes,
      idleMinutes: g.idleMinutes, applyTimeoutMs: CONNECT_APPLY_TIMEOUT_MS, session,
    };
  }

  /**
   * One session's progress and timeline: the grant's technician, or anyone
   * who can see the computer. Reading a Connect grant past its apply window
   * revokes it (reason timeout) first, so a stuck Connect fails closed.
   */
  async grant(actor: ActorContext, grantId: string, now = Date.now()) {
    this.assertEnabled();
    if (!GRANT_ID_RE.test(grantId)) throw new NotFoundException('Session not found');
    const head = await this.prisma.msaGrant.findUnique({ where: { id: grantId }, select: { endpointId: true } });
    if (!head) throw new NotFoundException('Session not found');
    await this.visible(actor, head.endpointId).catch(() => { throw new NotFoundException('Session not found'); });
    await this.grants.checkTimeout(head.endpointId, now);
    const g = await this.prisma.msaGrant.findUnique({ where: { id: grantId }, select: { ...GRANT_SELECT } });
    return (await this.shape(actor, [g!], now))[0];
  }

  /**
   * The Connect script for a Connect grant: the grant's technician only, the
   * launch re-authorized now (a revoked assignment or a pause since Connect
   * stops it), then MsaGrantService.release hands over the one-time
   * password once.
   */
  async connectScript(actor: ActorContext, grantId: string) {
    this.assertEnabled();
    if (!GRANT_ID_RE.test(grantId)) throw new NotFoundException('Session not found');
    const g = await this.prisma.msaGrant.findUnique({ where: { id: grantId }, select: { endpointId: true, technicianId: true, source: true, launchMode: true } });
    if (!g || g.source !== 'connect' || g.technicianId !== actor.userId || !g.launchMode) throw new NotFoundException('Session not found');
    const ep = await this.visible(actor, g.endpointId);
    const authz = await this.endpoints.canConnect(actor, ep.id, { mode: g.launchMode as ManagedLaunchMode, stage: 'connect', managed: true });
    if (!authz.ok) {
      await this.grants.revoke(actor, ep.id, { grantIds: [grantId], reason: 'session' });
      if (authz.message) throw new ForbiddenException({ code: authz.reason.toUpperCase(), status: authz.status, message: authz.message });
      throw new NotFoundException('Session not found');
    }
    const rel = await this.grants.release(actor, grantId);
    return { ...rel, endpointName: ep.hostname ?? ep.name ?? rel.rustdeskId };
  }

  // ── Reading ───────────────────────────────────────────────────────────────

  /** A computer's sessions, newest first (View computers, in scope). */
  async forEndpoint(actor: ActorContext, endpointId: string, now = Date.now()) {
    this.assertEnabled();
    const ep = await this.visible(actor, endpointId);
    await this.grants.checkTimeout(ep.id, now);
    const rows = await this.prisma.msaGrant.findMany({
      where: { endpointId: ep.id }, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: LIST_SESSIONS, select: { ...GRANT_SELECT },
    });
    return { sessions: await this.shape(actor, rows, now), canRevokeAny: this.mayRevokeAny(actor, ep.customerId) };
  }

  /** Live sessions on every computer this person can see (optionally one business): Remote support → Managed sessions. */
  async active(actor: ActorContext, businessId: string | null, now = Date.now()) {
    this.assertEnabled();
    const vis = this.acl.endpointVisibilityWhere(actor, businessId && ENTITY_ID_RE.test(businessId) ? businessId : null);
    const rows = await this.prisma.msaGrant.findMany({
      where: { state: { in: [...LIVE_GRANT_STATES] }, createdAt: { gte: new Date(now - 9 * 3_600_000) }, endpoint: vis },
      orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: 200,
      select: { ...GRANT_SELECT, endpoint: { select: { id: true, name: true, hostname: true, customerId: true, customer: { select: { name: true } } } } },
    });
    const shaped = await this.shape(actor, rows, now);
    const sessions = shaped.map((s, i) => {
      const e = rows[i].endpoint;
      return { ...s, endpoint: { id: e.id, name: e.name, hostname: e.hostname, businessId: e.customerId, businessName: e.customer?.name ?? null } };
    }).filter((s) => s.timeline.live);
    return { sessions, canRevokeAny: actor.isPlatformAdmin || (!actor.technician && this.acl.can(actor, CAP.COMPUTERS_EDIT)) };
  }

  // ── Revocation ────────────────────────────────────────────────────────────

  /** End one session. Its technician, or someone who may end any session on that computer. */
  async revokeOne(actor: ActorContext, grantId: string) {
    this.assertEnabled();
    if (!GRANT_ID_RE.test(grantId)) throw new NotFoundException('Session not found');
    const g = await this.prisma.msaGrant.findUnique({ where: { id: grantId }, select: { id: true, endpointId: true, technicianId: true, businessId: true } });
    if (!g) throw new NotFoundException('Session not found');
    await this.visible(actor, g.endpointId).catch(() => { throw new NotFoundException('Session not found'); });
    if (!this.mayRevoke(actor, g)) throw new ForbiddenException({ code: 'MSA_REVOKE_NOT_ALLOWED', message: 'Only the technician whose session it is, the customer\'s Owner or Admin, or a Platform Admin can disconnect it.' });
    const r = await this.grants.revoke(actor, g.endpointId, { grantIds: [g.id], reason: 'session' });
    return { revoked: r.revoked };
  }

  /**
   * End sessions by scope: a list of sessions, every session on a computer,
   * a technician's sessions (in one business, or every visible business for
   * a Platform Admin), or every session in a business. Each computer gets its
   * own signed revocation.
   */
  async revokeScope(actor: ActorContext, raw: unknown) {
    this.assertEnabled();
    const b = (raw ?? {}) as Record<string, unknown>;
    const scope = b.scope;
    const id = (k: string) => (typeof b[k] === 'string' && ENTITY_ID_RE.test(b[k] as string) ? (b[k] as string) : null);
    if (scope === 'sessions') {
      const ids = Array.isArray(b.grantIds) ? [...new Set(b.grantIds.filter((x): x is string => typeof x === 'string' && GRANT_ID_RE.test(x)))] : [];
      if (!ids.length || ids.length > BULK_REVOKE_MAX) throw new BadRequestException({ code: 'MSA_REVOKE_INVALID', message: `Name between 1 and ${BULK_REVOKE_MAX} sessions.` });
      const rows = await this.prisma.msaGrant.findMany({
        where: { id: { in: ids }, state: { in: [...LIVE_GRANT_STATES] }, endpoint: this.acl.endpointVisibilityWhere(actor) },
        select: { id: true, endpointId: true, technicianId: true, businessId: true },
      });
      const allowed = rows.filter((g) => this.mayRevoke(actor, g));
      const byEp = new Map<string, string[]>();
      for (const g of allowed) byEp.set(g.endpointId, [...(byEp.get(g.endpointId) ?? []), g.id]);
      let revoked = 0;
      for (const [ep, gids] of byEp) revoked += (await this.grants.revoke(actor, ep, { grantIds: gids, reason: 'session' })).revoked;
      return { revoked, computers: byEp.size, refused: rows.length - allowed.length };
    }
    if (scope === 'computer') {
      const endpointId = id('endpointId');
      if (!endpointId) throw new BadRequestException({ code: 'MSA_REVOKE_INVALID', message: 'Name the device.' });
      const ep = await this.visible(actor, endpointId);
      if (!this.mayRevokeAny(actor, ep.customerId)) throw new ForbiddenException({ code: 'MSA_REVOKE_NOT_ALLOWED', message: 'Disconnecting every session on a device is for the customer\'s Owner or Admin, or a Platform Admin.' });
      const r = await this.grants.revoke(actor, ep.id, { all: true, reason: 'computer' });
      return { revoked: r.revoked, computers: r.revoked ? 1 : 0 };
    }
    if (scope === 'technician' || scope === 'business') {
      const businessId = id('businessId');
      const technicianId = scope === 'technician' ? id('technicianId') : null;
      if (scope === 'technician' && !technicianId) throw new BadRequestException({ code: 'MSA_REVOKE_INVALID', message: 'Name the technician.' });
      if (scope === 'business' && !businessId) throw new BadRequestException({ code: 'MSA_REVOKE_INVALID', message: 'Name the customer.' });
      if (!actor.isPlatformAdmin) {
        const own = businessId ?? actor.businessId;
        if (!own || !this.mayRevokeAny(actor, own)) throw new ForbiddenException({ code: 'MSA_REVOKE_NOT_ALLOWED', message: 'Disconnecting a technician\'s or a customer\'s sessions is for that customer\'s Owner or Admin, or a Platform Admin.' });
      }
      const scopeBusiness = actor.isPlatformAdmin ? businessId : (businessId ?? actor.businessId);
      const rows = await this.prisma.msaGrant.findMany({
        where: {
          state: { in: [...LIVE_GRANT_STATES] }, ...(technicianId ? { technicianId } : {}), ...(scopeBusiness ? { businessId: scopeBusiness } : {}),
          endpoint: this.acl.endpointVisibilityWhere(actor, scopeBusiness),
        },
        distinct: ['endpointId'], select: { endpointId: true }, take: SCOPE_REVOKE_COMPUTERS_MAX,
      });
      let revoked = 0, computers = 0;
      for (const r of rows) {
        const n = (await this.grants.revoke(actor, r.endpointId, { ...(technicianId ? { technicianId } : { all: true }), reason: scope })).revoked;
        revoked += n;
        if (n) computers++;
      }
      return { revoked, computers };
    }
    throw new BadRequestException({ code: 'MSA_REVOKE_INVALID', message: 'scope must be sessions, device, technician or customer.' });
  }
}
