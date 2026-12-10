import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { ContainmentService } from '../containment/containment.service';
import { pauseMessage } from '../containment/pause';
import { ChatService, type UploadedChatFile } from '../chat/chat.service';
import { chatText, isClientId } from '../chat/chat-policy';
import { SupportRequestsService } from '../support-requests/support-requests.service';
import { TrayService } from './tray.service';
import { SESSION_TTL_MS, isCode, newSecret, readAssistCookie, sha256 } from './tray-policy';

/**
 * The /assist page's side (0.36). Its only credential is the cookie that
 * exchange() set — HttpOnly, Secure, SameSite=Strict, Path=/assist — for one
 * computer and at most one conversation, for at most two hours. It is not a
 * portal session and opens nothing else: no route outside /assist reads it.
 *
 *   exchange  the code from the tray's URL, consumed with one conditional
 *             update (unused, unexpired → used). A second use, a guessed
 *             code or an expired one is the same refusal, and the code
 *             cannot be replayed from browser history once it worked.
 *   state     the conversation this session is bound to — binding, on first
 *             sight, to the open one if it is this Windows account's.
 *   start     a chat the person starts (no conversation yet), with a
 *             support request in the queue so a technician sees it.
 *   messages  a reply (the 0.34 device reply rules: length, rate, client id).
 *   receipts  shown / read for technician messages, only what the page says.
 *   files     (0.44) send a file into, and read one from, this window's own
 *             conversation; the `remote` pause stops sending.
 *   end       the person ends the chat.
 */
@Injectable()
export class AssistService {
  private readonly logger = new Logger('Assist');

  constructor(
    private readonly prisma: PrismaService,
    private readonly containment: ContainmentService,
    private readonly chat: ChatService,
    private readonly support: SupportRequestsService,
    private readonly tray: TrayService,
  ) {}

  /** The code → a session token, or null. One conditional update decides; nothing is read first. */
  async exchange(code: unknown): Promise<string | null> {
    if (!isCode(code)) return null;
    const now = new Date();
    const hash = sha256(code);
    const claimed = await this.prisma.assistCode.updateMany({ where: { codeHash: hash, usedAt: null, expiresAt: { gt: now } }, data: { usedAt: now } });
    if (claimed.count !== 1) return null;
    const c = await this.prisma.assistCode.findUniqueOrThrow({ where: { codeHash: hash } });
    const token = newSecret();
    await this.prisma.assistSession.create({
      data: {
        tokenHash: sha256(token), endpointId: c.endpointId, conversationId: c.conversationId, localUser: c.localUser, via: c.via,
        createdAt: now, expiresAt: new Date(now.getTime() + SESSION_TTL_MS),
      },
    });
    return token;
  }

  /** The session the cookie names, live and unrevoked, on a computer that still exists — else 401. */
  async session(cookieHeader: string | undefined) {
    const token = readAssistCookie(cookieHeader);
    if (!token) throw new UnauthorizedException({ code: 'ASSIST_EXPIRED', message: 'This chat window has expired. Open the chat again from the tray icon.' });
    const s = await this.prisma.assistSession.findFirst({
      where: { tokenHash: sha256(token), revokedAt: null, expiresAt: { gt: new Date() }, endpoint: { status: { not: 'ARCHIVED' } } },
    });
    if (!s) throw new UnauthorizedException({ code: 'ASSIST_EXPIRED', message: 'This chat window has expired. Open the chat again from the tray icon.' });
    return s;
  }

  private async endpoint(endpointId: string) {
    return this.prisma.endpoint.findUniqueOrThrow({
      where: { id: endpointId },
      select: {
        id: true, tenantId: true, customerId: true, updateChannel: true, agentVersion: true,
        customer: { select: { name: true, chatRecording: true } },
        tenant: { select: { name: true, branding: { select: { supportEmail: true, supportPhone: true, accentColor: true } } } },
      },
    });
  }

  /**
   * Bind an unbound session to the open conversation if it is this account's
   * (or nobody's yet). 0.185 (§175): a session with no account binds nothing,
   * and a conversation is claimed for an account only by a conditional write
   * that is read back.
   */
  private async conversationFor(s: Awaited<ReturnType<AssistService['session']>>): Promise<string | null> {
    if (s.conversationId) return s.conversationId;
    if (!s.localUser) return null;
    const open = await this.prisma.chatConversation.findFirst({ where: { endpointId: s.endpointId, status: 'OPEN' }, select: { id: true, deviceUser: true } });
    if (!open) return null;
    if (!(await this.claimFor(open.id, open.deviceUser, s.localUser))) return null;
    await this.prisma.assistSession.updateMany({ where: { id: s.id, conversationId: null }, data: { conversationId: open.id } });
    const again = await this.prisma.assistSession.findUniqueOrThrow({ where: { id: s.id }, select: { conversationId: true } });
    return again.conversationId;
  }

  /** The conversation is this account's: it already was, or it was nobody's and this account claimed it. */
  private async claimFor(conversationId: string, deviceUser: string | null, localUser: string): Promise<boolean> {
    if (deviceUser) return deviceUser === localUser;
    await this.prisma.chatConversation.updateMany({ where: { id: conversationId, deviceUser: null }, data: { deviceUser: localUser } });
    const c = await this.prisma.chatConversation.findUnique({ where: { id: conversationId }, select: { deviceUser: true } });
    return c?.deviceUser === localUser;
  }

  async state(cookie: string | undefined) {
    const s = await this.session(cookie);
    const ep = await this.endpoint(s.endpointId);
    const cid = await this.conversationFor(s);
    const view = cid ? await this.chat.assistView(s.endpointId, cid) : null;
    const remote = await this.containment.blocking('remote', ep.customerId);
    const brand = this.tray.brand(ep);
    return {
      ...brand,
      retentionDays: this.chat.config.retentionDays,
      recordNew: await this.chat.recordingFor(ep.customer?.chatRecording),
      contained: remote ? pauseMessage(remote, 'remote') : null,
      canStart: !view && !!ep.customerId && !remote,
      startBlocked: !ep.customerId ? 'This computer is not assigned to a business yet, so a chat cannot be started from here.' : null,
      conversation: view?.conversation ?? null,
      messages: view?.messages ?? [],
    };
  }

  /**
   * The person starts a chat: a support request in the queue (so a
   * technician sees it — its description is a fixed sentence, never the
   * message, which would outlive an unrecorded chat), then the conversation,
   * then the first message. If a technician opened one meanwhile, the
   * message goes there instead.
   */
  async start(cookie: string | undefined, body: { text?: unknown; clientId?: unknown }) {
    const s = await this.session(cookie);
    if (s.conversationId) throw new ConflictException({ code: 'CHAT_ALREADY', message: 'This window already has a chat.' });
    // 0.185 (§175): a chat is one Windows account's; a window with no account starts none.
    if (!s.localUser) throw new ConflictException({ code: 'CHAT_USER_UNKNOWN', message: 'A chat is with one Windows account, and this one could not be identified. Open the chat again from the tray icon.' });
    const t = chatText(body?.text);
    if (!t.ok) throw new BadRequestException({ code: t.code === 'TOO_LONG' ? 'CHAT_TOO_LONG' : 'CHAT_EMPTY', message: 'A message must be 1 to 2,000 characters.' });
    if (!isClientId(body?.clientId)) throw new BadRequestException('clientId is required');
    const ep = await this.endpoint(s.endpointId);
    await this.containment.assertOpen('remote', ep.customerId);
    let requestId: string | null = null;
    const already = await this.prisma.chatConversation.findFirst({ where: { endpointId: s.endpointId, status: 'OPEN' }, select: { id: true, deviceUser: true } });
    if (already?.deviceUser && already.deviceUser !== s.localUser) {
      throw new ConflictException({ code: 'CHAT_OTHER_USER', message: 'This chat is with someone else signed in on this device.' });
    }
    if (!already) {
      try {
        const r = await this.support.agentSubmit(
          { id: ep.id, tenantId: ep.tenantId, customerId: ep.customerId },
          { localUser: s.localUser, via: s.via as 'signed' | 'tray_key' },
          { fixedDescription: 'The person at this computer started a chat from the tray. Open the computer\'s Chat tab to answer.', fromChat: true },
        );
        requestId = r.id;
      } catch (e) {
        // A full queue or the hourly cap does not stop the chat; it only means no new queue entry.
        this.logger.log(`tray chat start without a support request: ${String((e as Error)?.message ?? e)}`);
      }
    }
    const conv = await this.chat.endUserStart(
      { id: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, customerName: ep.customer?.name ?? null, customerRecording: ep.customer?.chatRecording ?? null },
      s.localUser, requestId,
    );
    if (conv.existing) {
      // 0.185 (§175): a technician's chat opened meanwhile is joined only if it
      // is this account's, or nobody's yet (then it becomes this account's).
      const cur = await this.prisma.chatConversation.findUnique({ where: { id: conv.id }, select: { deviceUser: true } });
      if (!(await this.claimFor(conv.id, cur?.deviceUser ?? null, s.localUser))) {
        throw new ConflictException({ code: 'CHAT_OTHER_USER', message: 'This chat is with someone else signed in on this device.' });
      }
    }
    if (conv.existing && requestId) {
      await this.prisma.chatConversation.updateMany({ where: { id: conv.id, supportRequestId: null }, data: { supportRequestId: requestId } });
    }
    const bound = await this.prisma.assistSession.updateMany({ where: { id: s.id, conversationId: null }, data: { conversationId: conv.id } });
    if (bound.count !== 1) throw new ConflictException({ code: 'CHAT_ALREADY', message: 'This window already has a chat.' });
    const m = await this.chat.deviceReply(s.endpointId, { conversationId: conv.id, clientId: body.clientId as string, text: body.text as string });
    return { conversationId: conv.id, messageId: m.id };
  }

  private async bound(cookie: string | undefined) {
    const s = await this.session(cookie);
    const cid = await this.conversationFor(s);
    if (!cid) throw new NotFoundException({ code: 'CHAT_NONE', message: 'There is no chat in this window yet.' });
    return { s, cid };
  }

  async send(cookie: string | undefined, body: { text?: unknown; clientId?: unknown }) {
    const { s, cid } = await this.bound(cookie);
    if (!isClientId(body?.clientId) || typeof body?.text !== 'string') throw new BadRequestException('clientId and text are required');
    return this.chat.deviceReply(s.endpointId, { conversationId: cid, clientId: body.clientId, text: body.text });
  }

  /**
   * A file from the person at the computer (0.44), into this window's own
   * conversation only. The cookie and x-assist were checked by
   * AssistUploadGuard before the upload was read; they are checked again
   * here, with the binding, as for every page write.
   */
  async sendAttachment(cookie: string | undefined, clientId: unknown, file: UploadedChatFile) {
    const { s, cid } = await this.bound(cookie);
    if (!isClientId(clientId)) throw new BadRequestException('clientId is required');
    const ep = await this.endpoint(s.endpointId);
    return this.chat.assistSendAttachment(s.endpointId, ep.customerId, cid, clientId, file);
  }

  /** A file in this window's own conversation — never another chat's, even on the same computer. */
  async attachment(cookie: string | undefined, attachmentId: string) {
    const { s, cid } = await this.bound(cookie);
    return this.chat.assistAttachment(s.endpointId, cid, attachmentId);
  }

  async receipts(cookie: string | undefined, body: { shown?: unknown; read?: unknown }) {
    const { s, cid } = await this.bound(cookie);
    return this.chat.assistReceipts(s.endpointId, cid, body);
  }

  async end(cookie: string | undefined) {
    const { s, cid } = await this.bound(cookie);
    return this.chat.assistEnd(s.endpointId, cid);
  }
}
