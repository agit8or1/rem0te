import {
  BadRequestException, ConflictException, ForbiddenException, HttpException, HttpStatus, Injectable, Logger, NotFoundException,
  OnModuleDestroy, OnModuleInit, UnauthorizedException,
} from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { assertAssigned } from '../common/unassigned';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { ContainmentService } from '../containment/containment.service';
import { pauseMessage } from '../containment/pause';
import { ChatService } from '../chat/chat.service';
import { deviceName } from '../chat/chat-policy';
import { EnrollmentService } from '../enrollment/enrollment.service';
import { SupportRequestsService } from '../support-requests/support-requests.service';
import { PsaService } from '../psa/psa.service';
import { UserNoticeService } from '../patching/user-notice.service';
import { SessionRecordingsService } from '../session-recordings/session-recordings.service';
import { runsSignedAgent } from '../common/agent-identity';
import {
  CODE_TTL_MS, MAX_CODES_PER_10_MIN, SELF_HELP_OUTCOMES, SELF_HELP_PER_HOUR, accent, detailLines, hashMatches, newSecret,
  newTrayKey, parseTrayKey, selfHelpTool, sha256, summaryLine, supportLine, toolsFor, type SelfHelpOutcome,
} from './tray-policy';

/**
 * The tray (0.36): what the tray on a managed Windows computer may ask of the
 * portal, and what a technician sees of it.
 *
 *   device   POST /tray/pair                  device secret, standard agent: issue the tray key
 *            POST /tray/status                device secret (signed) | tray key (standard)
 *            POST /tray/chat-code             …: a one-time /assist code (60 s)
 *            POST /tray/support-requests      …: a support request, optional usage + screenshot
 *            POST /tray/self-help/begin       …: may this tool run now? (catalog, containment, rate)
 *            POST /tray/self-help/result      …: what came of it
 *   portal   GET  /endpoints/:id/tray         computers:view (the device-list visibility rule)
 *            GET|PUT /chat-recording[...]     Business Owner / Platform Admin, fresh auth to change
 *
 * Two credentials, never confused:
 *   signed    the SYSTEM tray host of the signed agent, with the device
 *             secret (secretMatches, through EnrollmentService). Only a
 *             computer on the signed channel is answered this way.
 *   tray_key  a standard computer's tray, with the per-install key its
 *             SYSTEM heartbeat fetched over the device secret (/tray/pair).
 *             Readable by the computer's local users, so it can do only
 *             what the person at the computer can do through the tray —
 *             never an elevated tool, never anything a heartbeat does.
 * The computer is always the one the credential proved; a body never names it.
 */

export type TrayVia = 'signed' | 'tray_key';
export interface TrayDevice {
  endpointId: string;
  tenantId: string | null;
  customerId: string | null;
  via: TrayVia;
  /**
   * 0.185 (§175): the Windows account a standard tray's key belongs to. A
   * per-user key names it; the per-computer key is null (anyone at the
   * computer). Undefined for the signed tray host, which names the session's
   * account itself over the pipes it checked.
   */
  boundUser?: string | null;
}

/** At most this many per-user tray keys per computer (an RDS host); the oldest goes first. */
export const MAX_TRAY_USER_KEYS = 200;

const SWEEP_MS = 3600_000;
/** At most one `tray_key_retired` rejection audit row per computer per this long. */
export const RETIRED_TRAY_AUDIT_EVERY_MS = 24 * 3600_000;
/** Self-help runs are kept this long on the computer's history. */
export const SELF_HELP_RETENTION_DAYS = 400;

@Injectable()
export class TrayService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Tray');
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly containment: ContainmentService,
    private readonly chat: ChatService,
    private readonly enrollment: EnrollmentService,
    private readonly support: SupportRequestsService,
    private readonly psa: PsaService,
    private readonly notices: UserNoticeService,
    // 0.262 (§265): the recording setting the signed tray host records under.
    private readonly recordings: SessionRecordingsService,
  ) {}

  onModuleInit() {
    if (process.env.TRAY_SWEEP === 'off') return;
    this.timer = setInterval(() => { void this.sweep(); }, SWEEP_MS);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── Who is asking ─────────────────────────────────────────────────────────

  /**
   * The computer a tray request is from. A tray key wins if present (and is
   * the only thing a standard computer's tray holds); otherwise the device
   * secret, which is accepted here only from a computer on the signed channel.
   * Every failure is a 401 and an ENDPOINT_HEARTBEAT_REJECTED audit row.
   */
  async identify(body: { trayKey?: string; rustdeskId?: string; agentSecret?: string }): Promise<TrayDevice> {
    if (body.trayKey !== undefined) {
      const k = parseTrayKey(body.trayKey);
      const sel = { id: true, tenantId: true, customerId: true, updateChannel: true, signedSeenAt: true, status: true } as const;
      // 0.185 (§175): a per-user key first. It names its Windows account, and
      // the request is that account whatever its body says.
      const uk = k ? await this.prisma.trayUserKey.findUnique({ where: { keyId: k.keyId }, select: { keyHash: true, localUser: true, endpoint: { select: sel } } }) : null;
      const shared = k && !uk ? await this.prisma.endpoint.findUnique({ where: { trayKeyId: k.keyId }, select: { ...sel, trayKeyHash: true } }) : null;
      const ep = uk?.endpoint ?? shared ?? null;
      const keyHash = uk ? uk.keyHash : shared?.trayKeyHash ?? null;
      const boundUser = uk ? uk.localUser : null;
      // 0.65.1: the right key from a computer that has since moved to the
      // signed agent is the old standard tray still running in a Windows
      // session (it polls every minute until that session ends, and cannot be
      // told to stop). Still refused, but audited at most once a day per
      // computer — DEWEY-WKS2022 wrote 1,440 rejections a day and buried
      // everything else in Recent activity. A wrong key is audited every time.
      if (k && ep && hashMatches(keyHash, k.secret) && runsSignedAgent(ep) && ep.status !== 'ARCHIVED') {
        const recent = await this.prisma.activityLog.findFirst({
          where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: ep.id, createdAt: { gte: new Date(Date.now() - RETIRED_TRAY_AUDIT_EVERY_MS) }, metadata: { path: ['reason'], equals: 'tray_key_retired' } },
          select: { id: true },
        });
        if (!recent) {
          await this.audit.log({
            tenantId: ep.tenantId ?? undefined, action: 'ENDPOINT_HEARTBEAT_REJECTED', resource: 'endpoint', resourceId: ep.id,
            meta: { reason: 'tray_key_retired' },
          });
        }
        throw new UnauthorizedException({ code: 'TRAY_KEY_RETIRED', message: 'This computer runs the signed agent; the standard tray is retired. Sign out of Windows to close it.' });
      }
      if (!k || !ep || !hashMatches(keyHash, k.secret) || runsSignedAgent(ep) || ep.status === 'ARCHIVED') {
        // 0.185: aggregated (rejection-audit.ts), so a caller cannot grow the sealed log one row per guess.
        await this.enrollment.auditRejected(ep?.tenantId ?? null, ep?.id ?? null, null, 'tray_key_unauthenticated');
        throw new UnauthorizedException('This tray is not recognised');
      }
      return { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, via: 'tray_key', boundUser };
    }
    const dev = await this.enrollment.authenticateDevice(String(body.rustdeskId ?? ''), body.agentSecret, 'tray_unauthenticated');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: dev.endpointId }, select: { id: true, tenantId: true, customerId: true, updateChannel: true, signedSeenAt: true, status: true } });
    if (!ep || ep.status === 'ARCHIVED') throw new NotFoundException('This device is not attached to a computer');
    // 0.51 (§64): the signed agent by the sticky rule (runsSignedAgent), not
    // by the last heartbeat's channel, which an installer's own check-in used
    // to turn to 'legacy' for a few minutes after every signed install.
    if (!runsSignedAgent(ep)) {
      // A standard computer's tray speaks with its tray key; its device secret
      // stays with the SYSTEM heartbeat, which uses it only to pair.
      throw new ForbiddenException({ code: 'TRAY_KEY_REQUIRED', message: 'A standard agent\'s tray authenticates with its tray key.' });
    }
    return { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, via: 'signed' };
  }

  /**
   * POST /tray/pair: the standard agent's SYSTEM heartbeat, with the device
   * secret, asks for the tray key. Each call replaces the previous key (the
   * old one stops working at once). Only for a standard computer: the signed
   * agent's tray has no key — its SYSTEM host speaks for it.
   */
  async pair(body: { rustdeskId: string; agentSecret: string; localUser?: string }) {
    const dev = await this.enrollment.authenticateDevice(body.rustdeskId, body.agentSecret, 'tray_pair_unauthenticated');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: dev.endpointId }, select: { id: true, tenantId: true, customerId: true, updateChannel: true, signedSeenAt: true, trayKeyId: true, status: true } });
    if (!ep || ep.status === 'ARCHIVED') throw new NotFoundException('This device is not attached to a computer');
    if (runsSignedAgent(ep)) throw new ConflictException({ code: 'TRAY_SIGNED', message: 'The signed agent\'s tray needs no key: the agent speaks for it.' });
    // 0.57 (§70): no tray key for a computer in the unassigned pool.
    assertAssigned(ep);
    const k = newTrayKey();
    if (body.localUser !== undefined) {
      // 0.185 (§175): one key per Windows account. The SYSTEM heartbeat names
      // the account (it reads the session's owner, not anything the account
      // said) and writes the key where only that account can read it.
      const localUser = deviceName(body.localUser);
      if (!localUser) throw new BadRequestException({ code: 'TRAY_USER_INVALID', message: 'Name the Windows account the key is for.' });
      const replaced = await this.prisma.$transaction(async (tx) => {
        const had = await tx.trayUserKey.findUnique({ where: { endpointId_localUser: { endpointId: ep.id, localUser } }, select: { id: true } });
        if (had) {
          await tx.trayUserKey.update({ where: { id: had.id }, data: { keyId: k.keyId, keyHash: k.hash, createdAt: new Date() } });
          return true;
        }
        const n = await tx.trayUserKey.count({ where: { endpointId: ep.id } });
        if (n >= MAX_TRAY_USER_KEYS) {
          const oldest = await tx.trayUserKey.findMany({ where: { endpointId: ep.id }, orderBy: { createdAt: 'asc' }, take: n - MAX_TRAY_USER_KEYS + 1, select: { id: true } });
          await tx.trayUserKey.deleteMany({ where: { id: { in: oldest.map((o) => o.id) } } });
        }
        await tx.trayUserKey.create({ data: { endpointId: ep.id, localUser, keyId: k.keyId, keyHash: k.hash } });
        return false;
      });
      await this.audit.log({
        tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, action: 'TRAY_PAIRED', resource: 'endpoint', resourceId: ep.id,
        meta: { keyId: k.keyId, perUser: true, replaced },
      });
      return { trayKey: k.token, keyId: k.keyId };
    }
    await this.prisma.endpoint.update({ where: { id: ep.id }, data: { trayKeyId: k.keyId, trayKeyHash: k.hash, trayPairedAt: new Date() } });
    await this.audit.log({
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, action: 'TRAY_PAIRED', resource: 'endpoint', resourceId: ep.id,
      meta: { keyId: k.keyId, replaced: !!ep.trayKeyId },
    });
    return { trayKey: k.token, keyId: k.keyId };
  }

  /**
   * 0.185 (§175): the Windows account a tray request is from. The signed tray
   * host names it (it checked the pipe's client); a standard tray's per-user
   * key is bound to one; the per-computer key is nobody in particular (null),
   * and what its body says is ignored.
   */
  private userOf(dev: TrayDevice, raw: unknown): string | null {
    return dev.via === 'signed' ? deviceName(raw) : dev.boundUser ?? null;
  }

  private async context(dev: TrayDevice) {
    const ep = await this.prisma.endpoint.findUniqueOrThrow({
      where: { id: dev.endpointId },
      select: {
        id: true, tenantId: true, customerId: true, updateChannel: true, agentVersion: true,
        customer: { select: { name: true, chatRecording: true } },
        tenant: { select: { name: true, branding: { select: { supportEmail: true, supportPhone: true, accentColor: true } } } },
      },
    });
    return ep;
  }

  private async pauses(customerId: string | null) {
    const [remote, actions] = await Promise.all([this.containment.blocking('remote', customerId), this.containment.blocking('actions', customerId)]);
    return {
      remote: remote ? pauseMessage(remote, 'remote') : null,
      actions: actions ? pauseMessage(actions, 'actions') : null,
    };
  }

  /**
   * The brand the tray and the page show: from the portal's records, never
   * from a device or a message.
   *
   * 0.53.1: a name the records do not have is '' — the tray and /assist pick
   * the generic wording ("support", "your IT provider") themselves. Before,
   * a computer with no business was sent businessName 'Your IT provider', and
   * the tray drew "Support for Your IT provider". The provider is the
   * Tenant's name, not TenantBranding.portalTitle: that is the portal's page
   * title, defaults to 'Remote Support Portal' for every tenant, and would
   * read "MSP Reboot · supported by Remote Support Portal".
   */
  brand(ep: Awaited<ReturnType<TrayService['context']>>) {
    return {
      businessName: deviceName(ep.customer?.name ?? '') ?? '',
      providerName: deviceName(ep.tenant?.name ?? '') ?? '',
      supportText: supportLine(ep.tenant?.branding),
      accent: accent(ep.tenant?.branding?.accentColor),
    };
  }

  // ── POST /tray/status ─────────────────────────────────────────────────────

  async status(dev: TrayDevice, body: { delivered?: unknown; localUser?: unknown }) {
    const localUser = this.userOf(dev, body.localUser);
    const ep = await this.context(dev);
    const [chat, contained, recordNew, supportRequests, notice, recordingMode] = await Promise.all([
      this.chat.forTray(dev.endpointId, body.delivered),
      this.pauses(dev.customerId),
      this.chat.recordingFor(ep.customer?.chatRecording),
      this.psa.trayOffered(dev.customerId),
      // 0.253 (§254): a patch notice for the person at the device, only to a named Windows account.
      this.notices.forTray(dev.endpointId, localUser),
      // 0.262 (§265): only the signed agent records; off unless this server can keep recordings.
      dev.via === 'signed' ? this.recordings.modeForTray(dev.customerId) : Promise.resolve('off' as const),
    ]);
    const c = chat?.conversation;
    // 0.185 (§175): a chat is shown only to a known account, and only to its
    // own: no account (the per-computer key) is never the chat's account.
    const otherUser = !!c && (!localUser || (!!c.deviceUser && c.deviceUser !== localUser));
    return {
      ...this.brand(ep),
      agent: dev.via === 'signed' ? 'signed' : 'standard',
      hasBusiness: !!dev.customerId,
      // 0.51: "Open a support request" is offered only when a PSA connector is
      // enabled for this computer's business (or the platform default is).
      // The server decides; the tray hides the item when this is false.
      supportRequests,
      // The computer's own business id: the signed tray host matches it against
      // a business-scoped signed pause before an elevated tool runs.
      businessId: dev.customerId,
      chat: c && !otherUser
        ? {
          open: true, conversationId: c.id, startedBy: c.startedBy, recorded: c.recorded, unread: chat!.unread,
          // A technician started it and no window has opened it yet: the tray
          // in the console session opens it, as the 0.34 window did.
          autoOpen: c.startedBy === 'technician' && !c.deviceState,
        }
        : { open: false, otherUser },
      recordNew,
      contained,
      selfHelp: toolsFor(dev.via).map((t) => ({
        id: t.id, title: t.title, elevated: t.elevated,
        blocked: t.blockedBy.map((k) => contained[k]).find(Boolean) ?? null,
      })),
      // While a chat is open the tray asks every 10 s (for its badge); otherwise
      // it learns of a new chat from the heartbeat's signal file.
      // 0.253 (§254): an open notice is asked about every minute, so its answer lands inside the round.
      notice,
      sessionRecording: { mode: recordingMode },
      pollSeconds: c ? 10 : notice ? 60 : 600,
    };
  }

  // ── POST /tray/notice ─────────────────────────────────────────────────────

  /** 0.253 (§254): the person's answer to a patch notice; UserNoticeService decides it. The account is the one the credential names (signed: the host's session; standard: the key's). */
  async notice(dev: TrayDevice, body: { localUser?: unknown; noticeId?: unknown; round?: unknown; answer?: unknown; reason?: unknown }) {
    const { noticeId, round, answer, reason } = body;
    return this.notices.answer(dev, this.userOf(dev, body.localUser), { noticeId, round, answer, ...(reason !== undefined ? { reason } : {}) });
  }

  // ── POST /tray/chat-code ──────────────────────────────────────────────────

  /**
   * A one-time code for the /assist page, bound to this computer, to the open
   * conversation if there is one (claimed for this Windows account), and to
   * the account. 60 seconds, exchanged at most once; only its hash is kept.
   * The tray builds the URL itself, from the portal host it was installed
   * against: the response carries the code, never a URL.
   */
  async chatCode(dev: TrayDevice, body: { localUser?: unknown }) {
    const localUser = this.userOf(dev, body.localUser);
    // 0.185 (§175): a chat window is always one Windows account's. The
    // per-computer key, which every local user of a standard computer could
    // read, never opens one.
    if (!localUser) {
      throw new ForbiddenException({ code: 'TRAY_USER_KEY_REQUIRED', message: 'Chat needs this Windows account\'s own tray key. It is set up at the agent\'s next check-in; try again in a few minutes.' });
    }
    const recent = await this.prisma.assistCode.count({ where: { endpointId: dev.endpointId, createdAt: { gt: new Date(Date.now() - 10 * 60_000) } } });
    if (recent >= MAX_CODES_PER_10_MIN) {
      throw new HttpException({ code: 'CHAT_CODE_RATE_LIMITED', message: 'Too many chat windows opened. Wait a few minutes.' }, HttpStatus.TOO_MANY_REQUESTS);
    }
    const conversationId = await this.chat.bindForUser(dev.endpointId, localUser);
    if (!conversationId && !dev.customerId) {
      throw new ConflictException({ code: 'CHAT_UNSUPPORTED', reason: 'no_business', message: 'This computer is not assigned to a business yet.' });
    }
    const code = newSecret();
    const now = Date.now();
    await this.prisma.assistCode.create({
      data: { codeHash: sha256(code), endpointId: dev.endpointId, conversationId, localUser, via: dev.via, expiresAt: new Date(now + CODE_TTL_MS), createdAt: new Date(now) },
    });
    return { code, expiresAt: new Date(now + CODE_TTL_MS), conversationId };
  }

  // ── POST /tray/support-requests ───────────────────────────────────────────

  /**
   * 0.51: a tray support request is a PSA ticket. Refused before anything is
   * stored unless a connector is enabled for this computer
   * (SUPPORT_REQUEST_NOT_CONFIGURED), the notifications pause is clear and
   * the connector is ready. Then it is kept as a support request in Rem0te
   * (the computer's History, the screenshot), sent through the connector,
   * and the request's event log names the ticket. The queue entry is not a
   * notification, so nothing is sent twice. A send that fails leaves the
   * Rem0te request and says so (502 PSA_SEND_FAILED).
   */
  async supportRequest(dev: TrayDevice, body: { description?: unknown; localUser?: unknown; usage?: unknown; screenshot?: unknown }) {
    // 0.57 (§70): an unassigned computer has no business to send a ticket for.
    assertAssigned(dev);
    const eff = await this.psa.trayPrecheck({ id: dev.endpointId, customerId: dev.customerId });
    const localUser = this.userOf(dev, body.localUser);
    const r = await this.support.agentSubmit({ id: dev.endpointId, tenantId: dev.tenantId, customerId: dev.customerId }, {
      description: body.description, localUser, usage: body.usage, screenshot: body.screenshot, via: dev.via,
    });
    const [req, ep] = await Promise.all([
      this.prisma.supportRequest.findUniqueOrThrow({ where: { id: r.id }, select: { description: true, attachments: { select: { kind: true } } } }),
      this.prisma.endpoint.findUniqueOrThrow({ where: { id: dev.endpointId }, select: { name: true, customer: { select: { name: true } }, inventory: { select: { loggedOnUser: true } } } }),
    ]);
    const kinds = new Set(req.attachments.map((a) => a.kind));
    const sent = await this.psa.trayTicket(eff,
      { id: dev.endpointId, tenantId: dev.tenantId, customerId: dev.customerId, name: ep.name, businessName: ep.customer?.name ?? null, loggedOnUser: ep.inventory?.loggedOnUser ?? null },
      { id: r.id, text: req.description ?? '', windowsAccount: localUser, screenshot: kinds.has('screenshot'), usage: kinds.has('usage'), via: dev.via });
    await this.prisma.supportRequestEvent.create({
      data: {
        requestId: r.id, event: sent.ok ? 'sent_to_psa' : 'psa_failed',
        detail: sent.ok ? { connectorKind: eff.row.kind, ticketId: sent.ticketId, ref: sent.ref } : { connectorKind: eff.row.kind, status: sent.status },
      },
    });
    if (!sent.ok) {
      throw new HttpException({
        code: 'PSA_SEND_FAILED', id: r.id,
        message: 'Your request was saved and your IT provider can see it, but it could not be opened as a ticket in their ticketing system.',
      }, HttpStatus.BAD_GATEWAY);
    }
    return { id: r.id, ticket: { ref: sent.ref, system: sent.kindLabel } };
  }

  // ── POST /tray/self-help/* ────────────────────────────────────────────────

  /**
   * May this tool run now? The closed catalog (an unknown id is refused), the
   * credential (a tray key never runs an elevated tool), containment (an
   * `actions` pause stops every elevated tool; `remote` also stops the
   * RustDesk restart) and the per-computer rate. A run refused for
   * containment is still recorded, so the history says someone tried.
   */
  async selfHelpBegin(dev: TrayDevice, body: { tool?: unknown; localUser?: unknown }) {
    // 0.57 (§70): nothing runs on an unassigned computer, the tray's tools included.
    assertAssigned(dev);
    const t = selfHelpTool(body.tool);
    if (!t) throw new BadRequestException({ code: 'SELF_HELP_UNKNOWN', message: 'That is not one of the self-help tools.' });
    if (t.elevated && dev.via !== 'signed') {
      throw new ForbiddenException({ code: 'SELF_HELP_SIGNED_ONLY', message: 'This tool needs the signed agent: it runs as the system, and the standard agent\'s tray cannot ask for that.' });
    }
    const localUser = this.userOf(dev, body.localUser);
    const base = { tenantId: dev.tenantId, customerId: dev.customerId, endpointId: dev.endpointId, tool: t.id, localUser, via: dev.via };
    for (const kind of t.blockedBy) {
      const p = await this.containment.blocking(kind, dev.customerId);
      if (p) {
        const run = await this.prisma.traySelfHelpRun.create({ data: { ...base, status: 'refused', summary: 'Paused by your IT provider (containment).', finishedAt: new Date() }, select: { id: true } });
        await this.auditRun(dev, run.id, t.id, 'refused', false);
        throw new ForbiddenException({ code: 'CONTAINED', message: pauseMessage(p, kind), pauseId: p.id });
      }
    }
    const now = Date.now();
    const [inWindow, inHour] = await Promise.all([
      this.prisma.traySelfHelpRun.count({ where: { endpointId: dev.endpointId, tool: t.id, status: { not: 'refused' }, startedAt: { gt: new Date(now - t.windowMs) } } }),
      this.prisma.traySelfHelpRun.count({ where: { endpointId: dev.endpointId, status: { not: 'refused' }, startedAt: { gt: new Date(now - 3600_000) } } }),
    ]);
    if (inWindow >= t.perWindow || inHour >= SELF_HELP_PER_HOUR) {
      throw new HttpException({ code: 'SELF_HELP_RATE_LIMITED', message: `"${t.title}" has run too often on this computer. Try again later.` }, HttpStatus.TOO_MANY_REQUESTS);
    }
    const run = await this.prisma.traySelfHelpRun.create({ data: { ...base, status: 'running' }, select: { id: true } });
    return { runId: run.id, tool: t.id };
  }

  /**
   * What came of a run: the one begin() approved (by its id, this computer
   * only, once), or — `offline: true` — one the signed agent ran while the
   * portal could not be reached (a renewed address is exactly that case) and
   * reports afterwards. Offline reports are bounded: within 7 days, at most
   * 20 a day per computer, and never an elevated tool from a tray key.
   */
  async selfHelpResult(dev: TrayDevice, body: { runId?: unknown; tool?: unknown; outcome?: unknown; summary?: unknown; detail?: unknown; offline?: unknown; ranAt?: unknown; localUser?: unknown }) {
    const outcome = (SELF_HELP_OUTCOMES as readonly string[]).includes(String(body.outcome)) ? (body.outcome as SelfHelpOutcome) : null;
    if (!outcome) throw new BadRequestException({ code: 'SELF_HELP_OUTCOME', message: 'outcome must be succeeded, failed or refused' });
    const result = { status: outcome, summary: summaryLine(body.summary), detail: detailLines(body.detail) as unknown as Prisma.InputJsonValue, finishedAt: new Date() };
    if (typeof body.runId === 'string' && body.runId) {
      const r = await this.prisma.traySelfHelpRun.updateMany({ where: { id: body.runId, endpointId: dev.endpointId, status: 'running' }, data: result });
      if (r.count !== 1) throw new NotFoundException('Run not found');
      const run = await this.prisma.traySelfHelpRun.findUniqueOrThrow({ where: { id: body.runId }, select: { tool: true } });
      await this.auditRun(dev, body.runId, run.tool, outcome, false);
      return { recorded: true };
    }
    if (body.offline !== true) throw new BadRequestException({ code: 'SELF_HELP_NO_RUN', message: 'A result names the run it is for, or says it ran offline.' });
    const t = selfHelpTool(body.tool);
    if (!t) throw new BadRequestException({ code: 'SELF_HELP_UNKNOWN', message: 'That is not one of the self-help tools.' });
    if (t.elevated && dev.via !== 'signed') throw new ForbiddenException({ code: 'SELF_HELP_SIGNED_ONLY', message: 'This tool needs the signed agent.' });
    const ranAt = typeof body.ranAt === 'string' ? new Date(body.ranAt) : null;
    const now = Date.now();
    if (!ranAt || Number.isNaN(ranAt.getTime()) || ranAt.getTime() > now + 60_000 || ranAt.getTime() < now - 7 * 86_400_000) {
      throw new BadRequestException({ code: 'SELF_HELP_RAN_AT', message: 'ranAt must be within the last 7 days' });
    }
    const today = await this.prisma.traySelfHelpRun.count({ where: { endpointId: dev.endpointId, offline: true, finishedAt: { gt: new Date(now - 86_400_000) } } });
    if (today >= 20) throw new HttpException({ code: 'SELF_HELP_RATE_LIMITED', message: 'Too many offline reports today.' }, HttpStatus.TOO_MANY_REQUESTS);
    const run = await this.prisma.traySelfHelpRun.create({
      data: { tenantId: dev.tenantId, customerId: dev.customerId, endpointId: dev.endpointId, tool: t.id, localUser: this.userOf(dev, body.localUser), via: dev.via, offline: true, startedAt: ranAt, ...result },
      select: { id: true },
    });
    await this.auditRun(dev, run.id, t.id, outcome, true);
    return { recorded: true, runId: run.id };
  }

  /** The audit row: which tool and what came of it. Never the Windows account, never the output. */
  private auditRun(dev: TrayDevice, runId: string, tool: string, outcome: string, offline: boolean) {
    return this.audit.log({
      tenantId: dev.tenantId ?? undefined, customerId: dev.customerId ?? undefined, action: 'TRAY_SELF_HELP', resource: 'endpoint', resourceId: dev.endpointId,
      meta: { runId, tool, outcome, offline },
    });
  }

  // ── GET /endpoints/:id/tray ───────────────────────────────────────────────

  /**
   * What a technician sees of the tray on one computer: whether it has one,
   * the self-help runs (what, when, which Windows account, the result) and
   * the support requests it sent. The visibility rule AND-ed with the id; a
   * computer the caller cannot see is a 404.
   */
  async endpointTray(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] },
      select: { id: true, platform: true, updateChannel: true, chatProtocol: true, trayProtocol: true, trayKeyId: true, trayPairedAt: true },
    });
    if (!ep) throw new NotFoundException('Computer not found');
    const windows = /^windows/i.test(ep.platform ?? '');
    const kind = !windows ? 'unsupported'
      : ep.updateChannel === 'signed' ? ((ep.trayProtocol ?? 0) >= 1 ? 'signed' : 'none')
        : (ep.trayProtocol ?? 0) >= 1 && ep.trayKeyId ? 'standard' : 'none';
    const message = kind === 'unsupported'
      ? 'Linux and macOS have no tray yet.'
      : kind === 'signed' ? 'The signed agent starts the tray in every signed-in session. All six self-help tools are available.'
        : kind === 'standard' ? 'The standard agent installed the tray; it starts at sign-in. Only the three read-only self-help tools are available on the standard agent.'
          : ep.updateChannel === 'signed' ? 'This signed agent is older than 0.36 and has no tray. It gains one with its next update.'
            : 'No tray yet. Re-run the installer from this portal to add it; it starts at the next sign-in.';
    const [runs, requests] = await Promise.all([
      this.prisma.traySelfHelpRun.findMany({
        where: { endpointId }, orderBy: { startedAt: 'desc' }, take: 50,
        select: { id: true, tool: true, localUser: true, via: true, status: true, offline: true, summary: true, detail: true, startedAt: true, finishedAt: true },
      }),
      // 0.186 (§176, R01): support:requests with computers:view from one grant on this computer.
      this.acl.canOnEndpoint(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.SUPPORT_REQUESTS])
        ? this.prisma.supportRequest.findMany({
          where: { endpointId, origin: 'AGENT', anonymizedAt: null }, orderBy: { createdAt: 'desc' }, take: 10,
          select: { id: true, status: true, createdAt: true, contactName: true, _count: { select: { attachments: true } } },
        })
        : Promise.resolve(null),
    ]);
    // 0.51: the ticket each tray request became, if any (PsaTicket.sourceRef `support:<id>`).
    const tickets = requests?.length
      ? await this.prisma.psaTicket.findMany({ where: { endpointId, sourceRef: { in: requests.map((q) => `support:${q.id}`) } }, select: { sourceRef: true, connectorKind: true, ref: true } })
      : [];
    const byRef = new Map(tickets.map((t) => [t.sourceRef, t]));
    const withTickets = requests?.map((q) => {
      const t = byRef.get(`support:${q.id}`);
      return { ...q, psa: t ? { connectorKind: t.connectorKind, ref: t.ref } : null };
    }) ?? null;
    return { tray: { kind, protocol: ep.trayProtocol, pairedAt: ep.trayPairedAt, message }, selfHelp: runs, requests: withTickets };
  }

  // ── Chat recording settings ───────────────────────────────────────────────

  async recordingSettings(actor: ActorContext, businessId?: string) {
    const p = await this.prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { chatRecordingDefault: true } });
    const platformDefault = p?.chatRecordingDefault !== false;
    const id = this.acl.resolveScope(actor, businessId);
    const c = id ? await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, chatRecording: true } }) : null;
    return {
      platformDefault,
      canChangePlatform: actor.isPlatformAdmin,
      business: c ? { id: c.id, name: c.name, setting: c.chatRecording, effective: c.chatRecording ?? platformDefault, canChange: this.ownsBusiness(actor, c.id) } : null,
    };
  }

  private ownsBusiness(actor: ActorContext, businessId: string) {
    if (actor.technician) return false;
    if (actor.isPlatformAdmin) return true;
    return this.acl.isBusinessOwner(actor) && actor.businessId === businessId;
  }

  /** PUT /chat-recording { businessId?, recording: true | false | null }. Fresh authentication is checked by the controller. */
  async setBusinessRecording(actor: ActorContext, businessId: string | undefined, recording: boolean | null) {
    const id = this.acl.requireScope(actor, businessId);
    if (!this.ownsBusiness(actor, id)) throw new ForbiddenException('Only a Business Owner or a Platform Admin can change whether chats are recorded');
    const before = await this.prisma.customer.findUniqueOrThrow({ where: { id }, select: { chatRecording: true, tenantId: true } });
    await this.prisma.customer.update({ where: { id }, data: { chatRecording: recording } });
    await this.audit.log({
      tenantId: before.tenantId, customerId: id, actorId: actor.userId, actorIp: actor.ip,
      action: 'CHAT_RECORDING_CHANGED', resource: 'customer', resourceId: id,
      meta: { scope: 'business', before: before.chatRecording, after: recording },
    });
    return this.recordingSettings(actor, id);
  }

  /** PUT /chat-recording/platform { recording }. Platform Admin; fresh authentication checked by the controller. */
  async setPlatformRecording(actor: ActorContext, recording: boolean) {
    this.acl.assertPlatformAdmin(actor);
    const before = await this.prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { chatRecordingDefault: true } });
    await this.prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { chatRecordingDefault: recording }, create: { id: 'singleton', chatRecordingDefault: recording } });
    await this.audit.log({
      actorId: actor.userId, actorIp: actor.ip, action: 'CHAT_RECORDING_CHANGED', resource: 'platform_settings', resourceId: 'singleton',
      meta: { scope: 'platform', before: before?.chatRecordingDefault ?? true, after: recording },
    });
    return this.recordingSettings(actor);
  }

  // ── Sweep ─────────────────────────────────────────────────────────────────

  /** Expired codes and sessions go; self-help runs older than 400 days go. Nothing in the audit log is touched. */
  async sweep(now = new Date()) {
    try {
      const [codes, sessions, runs] = await Promise.all([
        this.prisma.assistCode.deleteMany({ where: { expiresAt: { lt: new Date(now.getTime() - 3600_000) } } }),
        this.prisma.assistSession.deleteMany({ where: { expiresAt: { lt: new Date(now.getTime() - 3600_000) } } }),
        this.prisma.traySelfHelpRun.deleteMany({ where: { startedAt: { lt: new Date(now.getTime() - SELF_HELP_RETENTION_DAYS * 86_400_000) } } }),
      ]);
      // A run the agent never reported on is closed as failed after an hour.
      await this.prisma.traySelfHelpRun.updateMany({ where: { status: 'running', startedAt: { lt: new Date(now.getTime() - 3600_000) } }, data: { status: 'failed', summary: 'The agent never reported a result.', finishedAt: now } });
      return { codes: codes.count, sessions: sessions.count, runs: runs.count };
    } catch (e) {
      this.logger.warn(`tray sweep failed: ${String(e)}`);
      return null;
    }
  }
}
