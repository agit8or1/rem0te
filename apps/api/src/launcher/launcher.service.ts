import {
  Injectable,
  NotFoundException,
  BadRequestException,
  UnauthorizedException,
  Logger,
  ForbiddenException,
} from '@nestjs/common';
import type { LaunchMode } from '../security-controls/access-policy.service';
import { JwtService } from '@nestjs/jwt';
import { createHash, randomBytes } from 'crypto';
import { purposeKeyHex } from '../common/purpose-keys';
import { OPEN_STATUSES, PRE_CLIENT_STATUSES } from '../sessions/session-state';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { LAUNCH_PEER_ID_RE, RustdeskService } from '../common/rustdesk.service';
import { IssueLauncherTokenDto, LauncherReportDto } from './dto/launcher.dto';
import { EndpointsService } from '../endpoints/endpoints.service';
import { QuickConnectService } from '../quick-connect/quick-connect.service';
import { SessionEventsService } from '../sessions/session-events.service';
import { PublicUrlService } from '../platform/public-url.service';

interface LauncherTokenPayload {
  sub: string;           // userId
  tenantId: string;
  sessionId?: string;
  targetEndpointId?: string;
  targetRustdeskId?: string;
  /** Business the token was minted in (signed, so not caller-controlled at redemption). */
  businessId?: string;
  /** 0.207: random, so two tokens minted in the same second for the same target are different tokens (and rows). */
  jti?: string;
  type: 'launcher';
}

@Injectable()
export class LauncherService {
  private readonly logger = new Logger(LauncherService.name);
  private readonly tokenTtlSeconds = 120;
  /**
   * 0.200.0 (§195): how long the launcher's report credential lives after it
   * redeems its link. The launcher reports within about fifteen seconds
   * (start, a few seconds' watch, two 2 s probes); 0168's CHECK holds the
   * same five minutes.
   */
  static readonly REPORT_TTL_MS = 5 * 60_000;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly jwtService: JwtService,
    private readonly config: ConfigService,
    private readonly acl: AccessControlService,
    private readonly rustdesk: RustdeskService,
    private readonly endpoints: EndpointsService,
    private readonly quickConnect: QuickConnectService,
    private readonly sessionEvents: SessionEventsService,
    private readonly urls: PublicUrlService,
  ) {}

  /**
   * Mint a short-lived deep-link token for the desktop launcher.
   *
   * A launcher token is a bearer credential for a specific machine, so the
   * business check has to happen here too — not only on the route that
   * eventually reveals the password.
   */
  async issueToken(actor: ActorContext, dto: IssueLauncherTokenDto) {
    if (!dto.endpointId && !dto.adHocRustdeskId) {
      throw new BadRequestException('Either endpointId or adHocRustdeskId is required');
    }
    // Members need computers:connect here as everywhere; a technician is
    // decided per computer by authorizeConnect (a preset holds no connect).
    if (!actor.technician || dto.adHocRustdeskId) this.acl.assertCapability(actor, CAP.COMPUTERS_CONNECT);
    const mode = (dto.mode ?? 'control') as LaunchMode;

    // 0.189 (§179): the ID becomes one argument of `rustdesk --connect <id>`
    // on the technician's computer, so it must be an ID and nothing that
    // rustdesk.exe could read as an option of its own. Spaces a person typed
    // between digit groups are dropped; anything else is refused.
    const adHocId = dto.adHocRustdeskId !== undefined ? dto.adHocRustdeskId.replace(/\s/g, '') : undefined;
    if (adHocId !== undefined && !LAUNCH_PEER_ID_RE.test(adHocId)) {
      throw new BadRequestException({ code: 'BAD_RUSTDESK_ID', message: 'That is not a RustDesk ID.' });
    }

    let targetRustdeskId = adHocId ?? null;
    const targetEndpointId = dto.endpointId ?? null;

    if (dto.endpointId) {
      // Confirms the computer is inside the caller's business before anything
      // else is read from it.
      await this.acl.assertEndpointInScope(actor, dto.endpointId, actor.technician ? CAP.COMPUTERS_VIEW : CAP.COMPUTERS_CONNECT);
      // The same decision as every other way of connecting: business scope
      // alone let a Business User with no grant on this computer launch it.
      // Counted against the fleet limits here, where the credential is minted.
      const decision = await this.endpoints.canConnect(actor, dto.endpointId, { mode, via: 'launcher', admit: 'launcher', stage: 'launcher_issue' });
      if (!decision.ok) {
        if (decision.message) throw new ForbiddenException({ code: decision.reason.toUpperCase(), status: decision.status, message: decision.message });
        throw new NotFoundException('Computer not found');
      }
      const endpoint = await this.prisma.endpoint.findUnique({
        where: { id: dto.endpointId },
        include: { rustdeskNode: { select: { rustdeskId: true } } },
      });
      if (!endpoint?.rustdeskNode?.rustdeskId) {
        throw new BadRequestException('That computer has no RustDesk ID assigned');
      }
      if (!LAUNCH_PEER_ID_RE.test(endpoint.rustdeskNode.rustdeskId)) {
        throw new BadRequestException({ code: 'BAD_RUSTDESK_ID', message: 'That computer reported a RustDesk ID the launcher cannot be given.' });
      }
      targetRustdeskId = endpoint.rustdeskNode.rustdeskId;
    } else if (dto.adHocRustdeskId) {
      // Ad-hoc targets are Quick Connect, which has its own three-way gate:
      // platform switch, business switch, and the capability. Checking only
      // the capability here let a launcher token bypass both switches.
      await this.quickConnect.assertUsable(actor);
      await this.quickConnect.refusePooled(adHocId!.replace(/-/g, ''));
      await this.quickConnect.admitLaunch(actor, 'launcher');
    }

    // A session id travels into the token and is written to when the token
    // is redeemed, so it is bound here to exactly one session: in the
    // caller's business, run by the caller, still before its client opened,
    // and for the same target the token launches. Until 0.19.12 only the
    // business was checked, so a token could be pointed at a colleague's
    // session (or a closed one) and its redemption written into it.
    if (dto.sessionId) {
      const scope = this.acl.resolveScope(actor);
      const session = await this.prisma.supportSession.findFirst({
        where: {
          id: dto.sessionId,
          technicianId: actor.userId,
          status: { in: PRE_CLIENT_STATUSES },
          ...(scope ? { customerId: scope } : {}),
          ...(targetEndpointId
            ? { endpointId: targetEndpointId }
            : { isAdHoc: true, adHocRustdeskId: { in: [adHocId!, dto.adHocRustdeskId!] } }),
        },
        select: { id: true },
      });
      if (!session) throw new NotFoundException('Session not found');
    }

    const tenantId = actor.tenantId;
    if (!tenantId) throw new BadRequestException('No platform context');
    const userId = actor.userId;

    const expiresAt = new Date(Date.now() + this.tokenTtlSeconds * 1000);

    // Build and sign the launcher JWT
    const payload: LauncherTokenPayload = {
      sub: userId,
      tenantId,
      type: 'launcher',
      // 0.207: two tokens for the same person and target within one second
      // signed to the same JWT, so the second insert hit the unique hash and
      // the request failed with a 500.
      jti: randomBytes(16).toString('hex'),
      ...(targetEndpointId ? { targetEndpointId } : {}),
      ...(targetRustdeskId ? { targetRustdeskId } : {}),
      ...(dto.sessionId ? { sessionId: dto.sessionId } : {}),
      ...(actor.businessId ? { businessId: actor.businessId } : {}),
    };

    // 0.186 (§176, R08): the launcher key, derived for this purpose only.
    const launcherSecret = purposeKeyHex(this.config.get<string>('LAUNCHER_TOKEN_SECRET'), 'launcher-token');
    const signedToken = await this.jwtService.signAsync(payload, {
      secret: launcherSecret,
      expiresIn: this.tokenTtlSeconds,
    });

    // Persist token record.
    //
    // The column holds a SHA-256 of the token, not the token: it is a bearer
    // credential for a specific machine, and every other one in this system
    // (claim tokens, connection grants, API keys) is stored hashed. Anything
    // that could read the table could otherwise replay a live one.
    const record = await this.prisma.launcherToken.create({
      data: {
        tenantId,
        userId,
        token: createHash('sha256').update(signedToken).digest('hex'),
        expiresAt,
        targetEndpointId,
        targetRustdeskId,
        supportSessionId: dto.sessionId ?? null,
        launchMode: mode,
      },
    });

    // 0.164: written before the token leaves; a failed record withholds it
    // and removes the row (logOrFail).
    await this.audit.logOrFail({
      tenantId,
      customerId: actor.businessId ?? undefined,
      actorId: userId,
      actorIp: actor.ip,
      action: 'LAUNCHER_TOKEN_ISSUED',
      resource: 'launcher_token',
      resourceId: record.id,
      meta: { targetRustdeskId, targetEndpointId, mode },
    }).catch(async (e) => {
      await this.prisma.launcherToken.deleteMany({ where: { id: record.id } }).catch(() => undefined);
      throw e;
    });

    const apiUrl = this.urls.api();
    // Use fragment (#) instead of query string — fragments are not sent to servers or logged by proxies
    const deepLink = `reboot-remote://launch#token=${signedToken}&api=${encodeURIComponent(apiUrl)}`;

    return { token: signedToken, deepLink, expiresAt };
  }

  async validateToken(rawToken: string, clientIp?: string) {
    // 0.186 (§176, R08): the launcher key, derived for this purpose only.
    const launcherSecret = purposeKeyHex(this.config.get<string>('LAUNCHER_TOKEN_SECRET'), 'launcher-token');

    let payload: LauncherTokenPayload;
    try {
      payload = await this.jwtService.verifyAsync<LauncherTokenPayload>(rawToken, {
        secret: launcherSecret,
      });
    } catch {
      throw new UnauthorizedException('Invalid or expired launcher token');
    }

    if (payload.type !== 'launcher') {
      throw new UnauthorizedException('Invalid token type');
    }

    const record = await this.prisma.launcherToken.findUnique({
      where: { token: createHash('sha256').update(rawToken).digest('hex') },
    });
    if (!record) throw new UnauthorizedException('Token not found');
    if (record.revokedAt) throw new UnauthorizedException('Token has been revoked');
    if (record.usedAt) throw new UnauthorizedException('Token has already been used');
    if (record.expiresAt < new Date()) throw new UnauthorizedException('Token has expired');
    // 0.189 (§179): a token minted before this check, or a row changed
    // since, is never handed to the launcher as an argument.
    if (!record.targetRustdeskId || !LAUNCH_PEER_ID_RE.test(record.targetRustdeskId)) {
      throw new UnauthorizedException('Token does not name a RustDesk ID');
    }

    // Re-run authorization NOW. The token was minted up to two minutes ago,
    // and in that window the user may have been suspended, offboarded, had a
    // technician assignment revoked or expire, or moved outside an access
    // schedule. Possession of a once-valid token is not authority.
    const authorized = await this.recheckAuthorization(record, payload);
    if (!authorized.ok) {
      await this.prisma.launcherToken.updateMany({
        where: { id: record.id, usedAt: null }, data: { revokedAt: new Date() },
      });
      await this.audit.log({
        tenantId: record.tenantId, actorId: record.userId, actorIp: clientIp,
        action: 'CONNECTION_GRANT_DENIED', resource: 'launcher_token', resourceId: record.id,
        meta: { reason: authorized.reason },
      });
      throw new UnauthorizedException('Authorization is no longer valid for this connection');
    }

    // Mark as used, and let the database decide who got there first.
    //
    // This was a read, a test of `usedAt`, and then a write: two redemptions of
    // the same token arriving together both passed the test before either
    // wrote, so "single-use" held only when nobody raced it. The conditional
    // update is the check.
    //
    // 0.200.0 (§195): the same update hands the launcher its report credential,
    // when the token names a session: 32 random bytes, only the hash stored,
    // on this row (one session), five minutes from now. It is spent with the
    // launcher token or not at all, so a second redemption can never mint a
    // second one.
    // Only for a session still open: a closed one has nothing left to report.
    const usedAt = new Date();
    const open = record.supportSessionId
      ? await this.prisma.supportSession.count({ where: { id: record.supportSessionId, status: { in: OPEN_STATUSES } } })
      : 0;
    const reportToken = open > 0 ? randomBytes(32).toString('hex') : null;
    const claimed = await this.prisma.launcherToken.updateMany({
      where: { id: record.id, usedAt: null, revokedAt: null },
      data: {
        usedAt,
        ...(reportToken ? {
          reportTokenHash: createHash('sha256').update(reportToken).digest('hex'),
          reportExpiresAt: new Date(usedAt.getTime() + LauncherService.REPORT_TTL_MS),
        } : {}),
      },
    });
    if (claimed.count === 0) throw new UnauthorizedException('Token has already been used');

    // Record that the client opened.
    //
    // The launcher used to POST this to /sessions/:id/events with its launcher
    // token as a bearer credential — which could never work: that route is
    // behind JwtAuthGuard and a launcher token is signed with a different
    // secret entirely. The call was fire-and-forget, so it failed silently and
    // the session simply never left PENDING.
    //
    // Redeeming the token IS the client opening, so the server records it here
    // rather than asking the client to report something we already observed.
    // Redeeming the token is the launcher ACKNOWLEDGING the launch — the one
    // thing the server observes directly. It used to be recorded as
    // CLIENT_OPENED with a start time, i.e. as a session having begun, before
    // the launcher had even spawned RustDesk.
    if (record.supportSessionId) {
      try {
        await this.sessionEvents.record(record.supportSessionId, {
          type: 'launcher_acknowledged', source: 'server', receivedAt: new Date(),
        }, { dedupeKey: `launcher:${record.id}`, metadata: { via: 'launcher_token' } });
      } catch (err) {
        // Telemetry must never block the launch the user is waiting on.
        this.logger.warn(`Could not record launcher acknowledgement for session ${record.supportSessionId}: ${err}`);
      }
    }

    // 0.207 (§201): written, or the redemption is refused, BEFORE anything
    // leaves: the launch coordinates and the session's report credential.
    // The token is spent either way (the claim above), so a failed write
    // hands nothing out and leaves nothing to retry with.
    await this.audit.logOrFail({
      tenantId: record.tenantId,
      actorId: record.userId,
      actorIp: clientIp,
      action: 'LAUNCHER_TOKEN_USED',
      resource: 'launcher_token',
      resourceId: record.id,
      meta: { targetRustdeskId: record.targetRustdeskId },
    });

    return {
      userId: record.userId,
      tenantId: record.tenantId,
      targetRustdeskId: record.targetRustdeskId,
      targetEndpointId: record.targetEndpointId,
      sessionId: record.supportSessionId,
      mode: record.launchMode,
      ...(await this.rustdeskLaunch()),
      // 0.200.0 (§195): for POST /launcher/report only, and only this session.
      ...(reportToken ? {
        reportToken,
        reportExpiresAt: new Date(usedAt.getTime() + LauncherService.REPORT_TTL_MS),
      } : {}),
    };
  }

  /**
   * 0.200.0 (§195): a report from the launcher about the one session its report
   * credential names. The credential is the bearer header and nothing else:
   * 64 lower-case hex characters, looked up by its hash on the launcher
   * token's row, refused once expired or revoked. A Connect script's
   * telemetry token (48 hex, on the session), a launcher token (a JWT) or a
   * session are none of these, and this credential is accepted by no other
   * route. The body names no session.
   */
  async recordReport(rawToken: string | undefined, dto: LauncherReportDto) {
    if (!rawToken || !/^[0-9a-f]{64}$/.test(rawToken)) throw new UnauthorizedException('Invalid or expired report credential');
    const row = await this.prisma.launcherToken.findUnique({
      where: { reportTokenHash: createHash('sha256').update(rawToken).digest('hex') },
      select: { supportSessionId: true, reportExpiresAt: true, revokedAt: true, usedAt: true },
    });
    if (!row?.supportSessionId || !row.usedAt || row.revokedAt || !row.reportExpiresAt || row.reportExpiresAt.getTime() <= Date.now()) {
      throw new UnauthorizedException('Invalid or expired report credential');
    }
    const r = await this.sessionEvents.recordLauncherReport(row.supportSessionId, dto);
    if (!r.ok) {
      throw new BadRequestException({
        code: r.code,
        message: r.code === 'BAD_REASON' ? 'That reason is not one this event takes.' : 'That report does not fit its event.',
      });
    }
    return { accepted: true, applied: r.applied, ...(r.status ? { status: r.status } : {}) };
  }

  private async recheckAuthorization(
    record: { userId: string; tenantId: string; targetEndpointId: string | null; launchMode: string },
    payload: LauncherTokenPayload,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (record.targetEndpointId) {
      const endpoint = await this.prisma.endpoint.findUnique({
        where: { id: record.targetEndpointId }, select: { customerId: true },
      });
      if (!endpoint) return { ok: false, reason: 'endpoint_not_found' };
      const actor = await this.endpoints.liveActor(record.userId, record.tenantId, endpoint.customerId);
      if (!actor) return { ok: false, reason: 'user_inactive' };
      // Same mode it was minted for; pause and protected class re-checked.
      const d = await this.endpoints.canConnect(actor, record.targetEndpointId, { mode: record.launchMode as LaunchMode, via: 'launcher', stage: 'launcher_redeem' });
      return d.ok ? { ok: true } : { ok: false, reason: d.reason };
    }
    // Ad-hoc (Quick Connect): the three switches and the capability, in the
    // business the token was minted in.
    const actor = await this.endpoints.liveActor(record.userId, record.tenantId, payload.businessId ?? null);
    if (!actor) return { ok: false, reason: 'user_inactive' };
    try {
      await this.quickConnect.assertUsable(actor);
      return { ok: true };
    } catch {
      return { ok: false, reason: 'quick_connect_not_usable' };
    }
  }

  /**
   * `host=…,key=…,api=,relay=…,` for `rustdesk --config <arg>` (plain text —
   * RustDesk does not parse a base64 form; see RustdeskServerConfig.configArg).
   *
   * The launcher used to spawn `rustdesk --connect <id>` and nothing else,
   * which quietly assumed the technician's RustDesk was already pointed at
   * this server. A stock client — a fresh install, or an auto-update that
   * replaced a Rem0te-configured build — talks to rustdesk.com's public
   * rendezvous instead, where our IDs do not exist, and RustDesk reports that
   * as "the target device is offline or does not exist". The endpoint looks
   * broken when nothing is wrong with it.
   *
   * Null when the platform has no usable relay host, which the launcher
   * treats as "connect with whatever the client already has".
   */
  private async rustdeskLaunch(): Promise<{ rustdeskConfig: string | null; relayHost: string | null }> {
    const c = await this.rustdesk.serverConfig();
    // 0.200.0 (§195): the host the launcher probes (TCP 21116 and 21117), from
    // this server, never from the link. serverConfig has already held it to
    // a hostname's characters.
    return { rustdeskConfig: c?.configArg ?? null, relayHost: c?.host ?? null };
  }

  /** Revoke an outstanding launcher token. Only its issuer's business may. */
  async revokeToken(actor: ActorContext, tokenId: string) {
    const record = await this.prisma.launcherToken.findFirst({
      where: {
        id: tokenId,
        ...(actor.isPlatformAdmin ? {} : {
          OR: [
            { userId: actor.userId },
            { user: { memberships: { some: { customerId: actor.businessId ?? '__none__' } } } },
          ],
        }),
      },
    });
    if (!record) throw new NotFoundException('Token not found');

    await this.prisma.launcherToken.update({
      where: { id: tokenId },
      data: { revokedAt: new Date() },
    });

    return { revoked: true };
  }
}
