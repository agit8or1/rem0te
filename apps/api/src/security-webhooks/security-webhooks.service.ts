import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { SecurityWebhook } from '@prisma/client';
import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { checkPublicHttpsUrl, OutboundError, safePost } from '../common/safe-https';
import { openSecret, sealSecret } from '../common/secret-box';
import { activePause, pauseMessage } from '../containment/pause';
import { SecurityExceptionsService } from '../security-center/security-exceptions.service';
import {
  DELIVERY_STATES, EVENT_LABEL, MAX_ATTEMPTS, MAX_PENDING, MAX_RESENDS, MAX_WEBHOOKS_PER_BUSINESS, RESEND_WITHIN_MS, RESPONSE_MAX_BYTES, SEND_TIMEOUT_MS, TEST_EVENT, WEBHOOK_EVENTS,
  cleanLabel, deliveryBody, parseEvents, resendRefusal, resultCode, secretOk, signDelivery, type DeliveryState,
} from './webhooks';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const PURPOSE = 'rem0te-security-webhook-secret-v1';
/** Deliveries shown per webhook: the newest. */
export const DELIVERY_LIST_MAX = 50;

const CreateBody = z.object({
  customerId: z.string().regex(ID_RE).optional(),
  label: z.string().max(200).nullable().optional(),
  url: z.string().max(2048),
  secret: z.string().max(256),
  events: z.array(z.string().max(40)).max(8),
  enabled: z.boolean().optional(),
}).strict();

const PatchBody = z.object({
  label: z.string().max(200).nullable().optional(),
  url: z.string().max(2048).optional(),
  secret: z.string().max(256).optional(),
  events: z.array(z.string().max(40)).max(8).optional(),
  enabled: z.boolean().optional(),
}).strict();

const bad = (code: string, message: string) => new BadRequestException({ code, message });
/** Why a resend was refused, in words (webhooks.ts resendRefusal names the code). */
const RESEND_WORDS: Readonly<Record<string, string>> = {
  DELIVERY_CANCELLED: 'A cancelled delivery is never resent: the webhook was switched off or deleted, or the computer moved.',
  DELIVERY_NOT_FINAL: 'Only a delivery that failed or expired can be resent.',
  RESEND_LIMIT: `A delivery can be resent at most ${MAX_RESENDS} times.`,
  DELIVERY_TOO_OLD: `Only a delivery queued in the last ${RESEND_WITHIN_MS / 86_400_000} days can be resent.`,
  EVENT_NOT_SUBSCRIBED: 'This webhook no longer subscribes to this event.',
};
const hostOf = (u: URL) => u.host.toLowerCase();

export interface WebhookView {
  id: string; customerId: string; customerName: string; label: string | null; host: string; signed: true;
  events: string[]; enabled: boolean; deleted: boolean; activeSince: string | null; createdAt: string; updatedAt: string;
  health: { lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null; failuresInRow: number; dropped: number };
  queue: Record<DeliveryState, number>;
}

/**
 * Security event webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md).
 * Settings: who may create, change, delete and test one. The sweep
 * (security-webhook-sweep.service.ts) queues and sends.
 *
 * Off by default: no webhook exists until a person with security:configure
 * and reach over the whole business creates one. Every route checks, in
 * order: security:configure, then the business (another business's webhook
 * or customer is a 404), then whole-business reach (a technician whose
 * grant names some devices only is SCOPE_TOO_WIDE: a webhook receives every
 * device's events).
 *
 *   create  validation (public HTTPS URL, secret 16–256, events from the
 *           closed list, label), the per-business cap, then assertFresh
 *           naming `security.webhook`, then SECURITY_WEBHOOK_CREATED with
 *           logOrFail (ids, host, events — never the URL or the secret),
 *           then the row.
 *   change  the same order; a new URL needs a new secret (the old one is
 *           dropped with the URL). Switching one off — and nothing else —
 *           never asks, cancels what is waiting, and is audited in the same
 *           transaction as the conditional write.
 *   delete  never asks: marks it deleted, drops the URL and the secret,
 *           cancels what is waiting, keeps the row and its deliveries.
 *   test    sends one signed `webhook.test` now, through safe-https, after
 *           the pauses; audited (logOrFail) before it leaves.
 *   resend  (0.134) puts a final delivery (failed or expired) back in the
 *           queue as a new attempt series: the same event id and body, a
 *           fresh signature when the sweep sends it. Never asks to confirm
 *           it is you (it widens nothing: the same receiver, already
 *           approved, and the same bytes). Refused for a webhook that is
 *           off, deleted or has no readable secret; at most MAX_RESENDS per
 *           delivery; audited (logOrFail) before the conditional write. It
 *           posts nothing itself: the sweep sends it, so a pause holds it
 *           exactly as it holds every delivery.
 */
@Injectable()
export class SecurityWebhooksService {
  private readonly encKey: string | undefined;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly exceptions: SecurityExceptionsService,
    config: ConfigService,
  ) {
    this.encKey = config.get<string>('ENCRYPTION_KEY');
  }

  // ── Who ───────────────────────────────────────────────────────────────────

  /** The business a request is about, and the person's whole-business reach over it with security:configure. */
  private async business(actor: ActorContext, asked: unknown): Promise<{ id: string; tenantId: string; name: string }> {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const raw = typeof asked === 'string' && asked ? asked : null;
    if (raw !== null && !ID_RE.test(raw)) throw bad('BAD_ID', 'customerId is not an id.');
    const own = actor.technician?.businessId ?? actor.businessId ?? null;
    if (!actor.isPlatformAdmin && raw && raw !== own) throw new NotFoundException('Customer not found');
    const id = actor.isPlatformAdmin ? raw : this.acl.requireScope(actor, null);
    if (!id) throw bad('CUSTOMER_REQUIRED', 'Name the customer the webhook is for.');
    const c = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, tenantId: true, name: true } });
    if (!c) throw new NotFoundException('Customer not found');
    if (!this.exceptions.mayWiden(actor, c.id)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'A security webhook receives events for every device of the customer, so it needs access to all of them.' });
    }
    return c;
  }

  /** One webhook this person may manage, or the same 404 as one that does not exist. */
  private async mine(actor: ActorContext, id: string): Promise<SecurityWebhook> {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!ID_RE.test(id)) throw new NotFoundException('Webhook not found');
    const w = await this.prisma.securityWebhook.findUnique({ where: { id } });
    const own = actor.technician?.businessId ?? actor.businessId ?? null;
    if (!w || (!actor.isPlatformAdmin && w.customerId !== own) || !this.exceptions.mayWiden(actor, w.customerId)) throw new NotFoundException('Webhook not found');
    return w;
  }

  // ── Views ─────────────────────────────────────────────────────────────────

  private async views(rows: SecurityWebhook[]): Promise<WebhookView[]> {
    if (!rows.length) return [];
    const ids = rows.map((r) => r.id);
    const [counts, custs] = await Promise.all([
      this.prisma.securityWebhookDelivery.groupBy({ by: ['webhookId', 'state'], where: { webhookId: { in: ids } }, _count: { _all: true } }),
      this.prisma.customer.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.customerId))] } }, select: { id: true, name: true } }),
    ]);
    const name = new Map(custs.map((c) => [c.id, c.name]));
    return rows.map((r) => {
      const queue = Object.fromEntries(DELIVERY_STATES.map((s) => [s, 0])) as Record<DeliveryState, number>;
      for (const c of counts) if (c.webhookId === r.id && (DELIVERY_STATES as readonly string[]).includes(c.state)) queue[c.state as DeliveryState] = c._count._all;
      return {
        id: r.id, customerId: r.customerId, customerName: name.get(r.customerId) ?? '—', label: r.label, host: r.host, signed: true as const,
        events: r.events, enabled: r.enabled, deleted: !!r.deletedAt, activeSince: r.activeSince?.toISOString() ?? null,
        createdAt: r.createdAt.toISOString(), updatedAt: r.updatedAt.toISOString(),
        health: { lastAttemptAt: r.lastAttemptAt?.toISOString() ?? null, lastSuccessAt: r.lastSuccessAt?.toISOString() ?? null, lastResult: r.lastResult, failuresInRow: r.failuresInRow, dropped: r.droppedCount },
        queue,
      };
    });
  }

  /** The webhooks of a business (a Platform Admin without a customer: every business's). Deleted ones only when asked. */
  async list(actor: ActorContext, q: Record<string, unknown>) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const everyBusiness = actor.isPlatformAdmin && !(typeof q.customerId === 'string' && q.customerId);
    const b = everyBusiness ? null : await this.business(actor, q.customerId);
    const withDeleted = q.deleted === 'true';
    const rows = await this.prisma.securityWebhook.findMany({
      where: { ...(b ? { customerId: b.id } : {}), ...(withDeleted ? {} : { deletedAt: null }) },
      orderBy: [{ deletedAt: { sort: 'desc', nulls: 'first' } }, { createdAt: 'asc' }], take: 200,
    });
    return {
      customerId: b?.id ?? null,
      events: WEBHOOK_EVENTS.map((e) => ({ id: e, label: EVENT_LABEL[e] })),
      limits: { perBusiness: MAX_WEBHOOKS_PER_BUSINESS, maxPending: MAX_PENDING, maxAttempts: MAX_ATTEMPTS, maxResends: MAX_RESENDS, resendWithinDays: RESEND_WITHIN_MS / 86_400_000 },
      webhooks: await this.views(rows),
    };
  }

  /**
   * The newest deliveries of one webhook: what was sent and how it went, and
   * (0.134) every resend — who asked, when, and what the series before it
   * ended as. Never the body. `resendable` is the server's own answer.
   */
  async deliveries(actor: ActorContext, id: string) {
    const w = await this.mine(actor, id);
    const rows = await this.prisma.securityWebhookDelivery.findMany({
      where: { webhookId: w.id }, orderBy: [{ createdAt: 'desc' }, { sequence: 'desc' }], take: DELIVERY_LIST_MAX,
      select: {
        id: true, type: true, sequence: true, state: true, attempts: true, lastResult: true, createdAt: true, lastAttemptAt: true, deliveredAt: true, nextAttemptAt: true,
        series: true, seriesStartedAt: true,
        resends: { orderBy: { series: 'asc' }, select: { series: true, requestedById: true, requestedAt: true, previousState: true, previousAttempts: true, previousResult: true } },
      },
    });
    const people = await this.prisma.user.findMany({
      where: { id: { in: [...new Set(rows.flatMap((r) => r.resends.map((x) => x.requestedById)))] } },
      select: { id: true, firstName: true, lastName: true, email: true },
    });
    const who = new Map(people.map((u) => [u.id, [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email]));
    const now = Date.now();
    const live = w.enabled && !w.deletedAt && !!w.secretEnc;
    return {
      webhookId: w.id,
      deliveries: rows.map(({ resends, ...r }) => ({
        ...r,
        nextAttemptAt: r.state === 'pending' ? r.nextAttemptAt : null,
        resendable: live && resendRefusal({ state: r.state, series: r.series, type: r.type, createdAt: r.createdAt.getTime() }, w.events, now) === null,
        resends: resends.map(({ requestedById, ...x }) => ({ ...x, requestedBy: who.get(requestedById) ?? 'A deleted user' })),
      })),
    };
  }

  // ── Create ────────────────────────────────────────────────────────────────

  private url(raw: unknown): { url: string; host: string } {
    const c = checkPublicHttpsUrl(raw, 'The webhook URL');
    if (!c.ok) throw bad('INVALID_URL', c.reason);
    return { url: c.url.toString(), host: hostOf(c.url) };
  }

  private seal(secret: unknown): string {
    if (!secretOk(secret)) throw bad('INVALID_SECRET', 'The signing secret must be 16–256 printable characters with no spaces.');
    return sealSecret(this.encKey, PURPOSE, secret);
  }

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const d = CreateBody.safeParse(raw ?? {});
    if (!d.success) throw bad('INVALID_REQUEST', d.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const b = await this.business(actor, d.data.customerId);
    const { url, host } = this.url(d.data.url);
    const events = parseEvents(d.data.events);
    if (!events) throw bad('INVALID_EVENTS', `Choose at least one of: ${WEBHOOK_EVENTS.join(', ')}.`);
    const label = cleanLabel(d.data.label);
    if (label === undefined) throw bad('INVALID_LABEL', 'A label is up to 60 characters with no control characters.');
    if (!secretOk(d.data.secret)) throw bad('INVALID_SECRET', 'The signing secret must be 16–256 printable characters with no spaces.');
    const live = await this.prisma.securityWebhook.count({ where: { customerId: b.id, deletedAt: null } });
    if (live >= MAX_WEBHOOKS_PER_BUSINESS) throw new ConflictException({ code: 'TOO_MANY_WEBHOOKS', message: `A customer has at most ${MAX_WEBHOOKS_PER_BUSINESS} security webhooks. Delete one first.` });

    assertFresh(freshMethod, { action: 'security.webhook', message: 'A security webhook sends this customer\'s security events to another system. Confirm it is you.' });

    const secretEnc = this.seal(d.data.secret);
    const enabled = d.data.enabled ?? true;
    const id = randomBytes(16).toString('hex');
    const now = new Date();
    await this.audit.logOrFail({
      action: 'SECURITY_WEBHOOK_CREATED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
      resource: 'security_webhook', resourceId: id,
      meta: { webhookId: id, host, events, enabled, hasLabel: label !== null, secret: 'set', viaTechnicianAssignment: !!actor.technician },
    });
    const row = await this.prisma.securityWebhook.create({
      data: { id, tenantId: b.tenantId, customerId: b.id, label, url, host, secretEnc, events, enabled, activeSince: enabled ? now : null, createdById: actor.userId, createdAt: now, updatedAt: now, updatedById: actor.userId },
    });
    return (await this.views([row]))[0];
  }

  // ── Change ────────────────────────────────────────────────────────────────

  async update(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    const w = await this.mine(actor, id);
    if (w.deletedAt) throw new ConflictException({ code: 'WEBHOOK_DELETED', message: 'This webhook was deleted. Create another.' });
    const d = PatchBody.safeParse(raw ?? {});
    if (!d.success) throw bad('INVALID_REQUEST', d.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const p = d.data;

    const next: { label?: string | null; url?: string; host?: string; secretEnc?: string; events?: string[]; enabled?: boolean } = {};
    const changed: string[] = [];
    if (p.label !== undefined) {
      const l = cleanLabel(p.label);
      if (l === undefined) throw bad('INVALID_LABEL', 'A label is up to 60 characters with no control characters.');
      if (l !== w.label) { next.label = l; changed.push('label'); }
    }
    if (p.url !== undefined) {
      const u = this.url(p.url);
      if (u.url !== w.url) {
        // A secret is kept only for the same URL: a new address needs a new secret, and the old one is dropped.
        if (p.secret === undefined) throw bad('SECRET_REQUIRED', 'A new webhook URL needs a new signing secret: the old one is dropped with the old URL.');
        next.url = u.url; next.host = u.host; changed.push('url');
      }
    }
    if (p.secret !== undefined) {
      if (!secretOk(p.secret)) throw bad('INVALID_SECRET', 'The signing secret must be 16–256 printable characters with no spaces.');
      changed.push('secret');
    }
    if (p.events !== undefined) {
      const e = parseEvents(p.events);
      if (!e) throw bad('INVALID_EVENTS', `Choose at least one of: ${WEBHOOK_EVENTS.join(', ')}.`);
      if (e.join() !== w.events.join()) { next.events = e; changed.push('events'); }
    }
    if (p.enabled !== undefined && p.enabled !== w.enabled) { next.enabled = p.enabled; changed.push(p.enabled ? 'enabled' : 'disabled'); }
    if (!changed.length) return (await this.views([w]))[0];

    // Switching off, and nothing else, never asks; anything else does.
    const onlyOff = changed.length === 1 && changed[0] === 'disabled';
    if (onlyOff) return this.switchOff(actor, w);

    assertFresh(freshMethod, { action: 'security.webhook', message: 'This changes where, or what, this customer\'s security events are sent. Confirm it is you.' });
    if (p.secret !== undefined) next.secretEnc = this.seal(p.secret);
    const now = new Date();
    await this.audit.logOrFail({
      action: 'SECURITY_WEBHOOK_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: w.tenantId, customerId: w.customerId,
      resource: 'security_webhook', resourceId: w.id,
      meta: {
        webhookId: w.id, op: 'changed', changed, host: next.host ?? w.host, ...(next.host ? { previousHost: w.host } : {}),
        events: next.events ?? w.events, enabled: next.enabled ?? w.enabled,
        secret: p.secret !== undefined ? 'replaced' : 'kept', viaTechnicianAssignment: !!actor.technician,
      },
    });
    const res = await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityWebhook.updateMany({
        where: { id: w.id, updatedAt: w.updatedAt, deletedAt: null },
        data: { ...next, ...(next.enabled === true ? { activeSince: now, failuresInRow: 0 } : {}), updatedAt: now, updatedById: actor.userId },
      });
      if (!u.count) return false;
      // Switched off with other changes: what was waiting is not sent.
      if (next.enabled === false) await tx.securityWebhookDelivery.updateMany({ where: { webhookId: w.id, state: 'pending' }, data: { state: 'cancelled', finishedAt: now, lastResult: 'DISABLED' } });
      return true;
    });
    if (!res) throw new ConflictException({ code: 'WEBHOOK_CHANGED', message: 'The webhook changed while you were editing it. Reload and try again.' });
    return (await this.views([await this.prisma.securityWebhook.findUniqueOrThrow({ where: { id: w.id } })]))[0];
  }

  /** Off: never asks. One conditional write, what is waiting cancelled, and its audit row, in one transaction. */
  private async switchOff(actor: ActorContext, w: SecurityWebhook) {
    const now = new Date();
    const ok = await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityWebhook.updateMany({ where: { id: w.id, enabled: true, deletedAt: null }, data: { enabled: false, updatedAt: now, updatedById: actor.userId } });
      if (!u.count) return false;
      const c = await tx.securityWebhookDelivery.updateMany({ where: { webhookId: w.id, state: 'pending' }, data: { state: 'cancelled', finishedAt: now, lastResult: 'DISABLED' } });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_WEBHOOK_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: w.tenantId, customerId: w.customerId,
          resource: 'security_webhook', resourceId: w.id,
          meta: { webhookId: w.id, op: 'disabled', changed: ['disabled'], host: w.host, cancelled: c.count, viaTechnicianAssignment: !!actor.technician },
        }),
      });
      return true;
    });
    if (!ok) throw new ConflictException({ code: 'WEBHOOK_CHANGED', message: 'The webhook changed while you were editing it. Reload and try again.' });
    return (await this.views([await this.prisma.securityWebhook.findUniqueOrThrow({ where: { id: w.id } })]))[0];
  }

  // ── Delete ────────────────────────────────────────────────────────────────

  /** Never asks. Marks it deleted, drops the URL and the secret, cancels what is waiting; the row and its log stay. */
  async remove(actor: ActorContext, id: string) {
    const w = await this.mine(actor, id);
    if (w.deletedAt) throw new ConflictException({ code: 'WEBHOOK_DELETED', message: 'This webhook was already deleted.' });
    const now = new Date();
    const ok = await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityWebhook.updateMany({
        where: { id: w.id, deletedAt: null },
        data: { deletedAt: now, enabled: false, url: null, secretEnc: null, updatedAt: now, updatedById: actor.userId },
      });
      if (!u.count) return false;
      const c = await tx.securityWebhookDelivery.updateMany({ where: { webhookId: w.id, state: 'pending' }, data: { state: 'cancelled', finishedAt: now, lastResult: 'DELETED' } });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_WEBHOOK_DELETED', actorId: actor.userId, actorIp: actor.ip, tenantId: w.tenantId, customerId: w.customerId,
          resource: 'security_webhook', resourceId: w.id,
          meta: { webhookId: w.id, host: w.host, cancelled: c.count, viaTechnicianAssignment: !!actor.technician },
        }),
      });
      return true;
    });
    if (!ok) throw new ConflictException({ code: 'WEBHOOK_DELETED', message: 'This webhook was already deleted.' });
    return { deleted: true, id: w.id };
  }

  // ── Test ──────────────────────────────────────────────────────────────────

  /**
   * Send one signed `webhook.test` now. Never asks to confirm it is you; the
   * pauses hold it as they hold every delivery; audited (logOrFail) before it
   * leaves. Nothing is queued and the webhook's health is not changed.
   */
  async test(actor: ActorContext, id: string) {
    const w = await this.mine(actor, id);
    if (w.deletedAt || !w.url || !w.secretEnc) throw new ConflictException({ code: 'WEBHOOK_DELETED', message: 'This webhook was deleted.' });
    for (const kind of ['integration', 'notifications'] as const) {
      const p = await activePause(this.prisma, kind, w.customerId);
      if (p) throw new ConflictException({ code: 'PAUSED', message: pauseMessage(p, kind) });
    }
    let secret: string;
    try { secret = openSecret(this.encKey, PURPOSE, w.secretEnc); } catch { throw new ConflictException({ code: 'SECRET_UNREADABLE', message: 'The signing secret cannot be read on this server (was ENCRYPTION_KEY changed?). Save a new secret.' }); }
    const eventId = randomUUID();
    await this.audit.logOrFail({
      action: 'SECURITY_WEBHOOK_TESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: w.tenantId, customerId: w.customerId,
      resource: 'security_webhook', resourceId: w.id,
      meta: { webhookId: w.id, host: w.host, eventId, viaTechnicianAssignment: !!actor.technician },
    });
    const body = deliveryBody({ id: eventId, type: TEST_EVENT, sequence: 0, occurredAt: new Date(), businessId: w.customerId, data: {} });
    const ts = String(Math.floor(Date.now() / 1000));
    const headers = {
      'content-type': 'application/json', 'user-agent': 'rem0te-security-webhooks/1', 'x-rem0te-event': TEST_EVENT, 'x-rem0te-event-id': eventId,
      'x-rem0te-timestamp': ts, 'x-rem0te-signature': signDelivery(secret, ts, body), 'x-rem0te-attempt': '1',
    };
    try {
      const r = await safePost(w.url, headers, body, { timeoutMs: SEND_TIMEOUT_MS, maxBytes: RESPONSE_MAX_BYTES });
      return { ok: r.status >= 200 && r.status < 300, result: resultCode({ status: r.status }), eventId, host: w.host };
    } catch (e) {
      return { ok: false, result: resultCode({ code: e instanceof OutboundError ? e.code : 'NETWORK' }), eventId, host: w.host };
    }
  }

  // ── Resend ────────────────────────────────────────────────────────────────

  /**
   * Put one final delivery back in the queue as a new attempt series (0.134,
   * sec.webhooks-replay, §126). In order: who (security:configure, the
   * business, whole-business reach: another business's webhook or delivery is
   * the same 404 as one that does not exist); the webhook (on, not deleted, a
   * readable secret); the delivery's own refusal (final, under MAX_RESENDS,
   * young enough, still subscribed); the computer still the business's; the
   * queue cap; SECURITY_WEBHOOK_RESENT with logOrFail (ids only); then, in one
   * transaction, the SecurityWebhookResend row (what the series before ended
   * as) and the conditional move back to `pending`. Never asks to confirm it
   * is you, and sends nothing: the sweep does, under the pauses.
   */
  async resend(actor: ActorContext, id: string, deliveryId: string) {
    const w = await this.mine(actor, id);
    if (!ID_RE.test(deliveryId)) throw new NotFoundException('Delivery not found');
    if (w.deletedAt || !w.url || !w.secretEnc) throw new ConflictException({ code: 'WEBHOOK_DELETED', message: 'This webhook was deleted.' });
    if (!w.enabled) throw new ConflictException({ code: 'WEBHOOK_DISABLED', message: 'This webhook is switched off. Switch it on to resend an event.' });
    try { openSecret(this.encKey, PURPOSE, w.secretEnc); } catch { throw new ConflictException({ code: 'SECRET_UNREADABLE', message: 'The signing secret cannot be read on this server (was ENCRYPTION_KEY changed?). Save a new secret.' }); }
    const d = await this.prisma.securityWebhookDelivery.findFirst({ where: { id: deliveryId, webhookId: w.id, customerId: w.customerId } });
    if (!d) throw new NotFoundException('Delivery not found');
    const refusal = resendRefusal({ state: d.state, series: d.series, type: d.type, createdAt: d.createdAt.getTime() }, w.events, Date.now());
    if (refusal) throw new ConflictException({ code: refusal, message: RESEND_WORDS[refusal] ?? 'This delivery cannot be resent.' });
    if (d.endpointId && !(await this.prisma.endpoint.findFirst({ where: { id: d.endpointId, customerId: w.customerId }, select: { id: true } }))) {
      throw new ConflictException({ code: 'COMPUTER_MOVED', message: 'The computer this event is about is no longer this customer\'s.' });
    }
    if ((await this.prisma.securityWebhookDelivery.count({ where: { webhookId: w.id, state: 'pending' } })) >= MAX_PENDING) {
      throw new ConflictException({ code: 'QUEUE_FULL', message: `${MAX_PENDING} deliveries are already waiting for this webhook.` });
    }
    const series = d.series + 1;
    await this.audit.logOrFail({
      action: 'SECURITY_WEBHOOK_RESENT', actorId: actor.userId, actorIp: actor.ip, tenantId: w.tenantId, customerId: w.customerId,
      resource: 'security_webhook', resourceId: w.id,
      meta: { webhookId: w.id, deliveryId: d.id, eventId: d.id, type: d.type, series, previousState: d.state, previousAttempts: d.attempts, viaTechnicianAssignment: !!actor.technician },
    });
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      await tx.securityWebhookResend.create({
        data: {
          id: randomBytes(16).toString('hex'), deliveryId: d.id, webhookId: w.id, tenantId: w.tenantId, customerId: w.customerId, series,
          requestedById: actor.userId, requestedAt: now, previousState: d.state, previousAttempts: d.attempts, previousResult: d.lastResult?.slice(0, 40) ?? null,
          previousLastAttemptAt: d.lastAttemptAt, previousFinishedAt: d.finishedAt ?? now,
        },
      });
      const u = await tx.securityWebhookDelivery.updateMany({
        where: { id: d.id, webhookId: w.id, state: d.state, series: d.series },
        data: { state: 'pending', series, seriesStartedAt: now, attempts: 0, nextAttemptAt: now, claimedUntil: null, finishedAt: null, lastResult: 'RESENT' },
      });
      if (!u.count) throw new ConflictException({ code: 'DELIVERY_CHANGED', message: 'This delivery changed meanwhile. Reload and try again.' });
    }).catch((e) => {
      // Another resend took this series first (0123's unique index or its trigger): the same answer as a lost conditional write.
      if (e instanceof ConflictException) throw e;
      if ((e as { code?: string })?.code === 'P2002' || /check_violation|stays finished|not a final delivery/.test(String((e as Error)?.message))) {
        throw new ConflictException({ code: 'DELIVERY_CHANGED', message: 'This delivery changed meanwhile. Reload and try again.' });
      }
      throw e;
    });
    // Queued: the sweep sends it. A pause holds it exactly as it holds every delivery; the answer says so.
    const held = !!(await activePause(this.prisma, 'integration', w.customerId)) || !!(await activePause(this.prisma, 'notifications', w.customerId));
    return { resent: true, deliveryId: d.id, eventId: d.id, series, held };
  }
}
