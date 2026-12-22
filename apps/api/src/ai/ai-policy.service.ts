import { BadRequestException, ConflictException, HttpException, Injectable, NotFoundException, ServiceUnavailableException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { ActorContext } from '../rbac/access-control.service';
import { checkListing, entryOrigin, matchListed } from '../common/safe-listed';

/**
 * Administration → AI (0.263, §266): the Platform Admin's list of local AI
 * endpoints, and AI on or off per customer. Platform Admin only (the
 * controller's class guard). Adding an endpoint, and any customer change
 * that can switch AI on, needs fresh authentication (catalog key
 * ai.settings); removing one, or switching AI off, never does.
 *
 * Every change and its audit row are written in one transaction: a change
 * nobody can see afterwards is not made (503 AUDIT_UNAVAILABLE). Audit rows
 * carry the origin, addresses and label of an endpoint, or a customer's
 * before and after; never a key and never any text sent to a model.
 */
const PolicyInput = z.object({ enabled: z.boolean().nullable() }).strict();
const DefaultInput = z.object({ enabled: z.boolean() }).strict();
const ListingInput = z.object({ url: z.string().max(2048), addresses: z.array(z.string().max(64)).max(8).optional(), label: z.string().max(200) }).strict();

const bad = (e: z.ZodError) => new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });

@Injectable()
export class AiPolicyService {
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  /** A state change and its audit row together, or neither. */
  private async atomically<T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> {
    try {
      return await this.prisma.$transaction(fn);
    } catch (e) {
      if (e instanceof HttpException) throw e;
      throw new ServiceUnavailableException({ code: 'AUDIT_UNAVAILABLE', message: 'This was not done: the change and its audit record could not be written together. Try again shortly.' });
    }
  }

  // ── Local endpoints ───────────────────────────────────────────────────────

  async listEndpoints() {
    const [rows, s] = await Promise.all([
      this.prisma.aiLocalEndpoint.findMany({ orderBy: { createdAt: 'asc' } }),
      this.prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { baseUrl: true } }),
    ]);
    const used = s?.baseUrl ? matchListed(s.baseUrl, rows.map((r) => ({ ...r, scheme: r.scheme as 'http' | 'https' })))?.id ?? null : null;
    return rows.map((r) => ({ id: r.id, origin: entryOrigin(r), scheme: r.scheme, host: r.host, port: r.port, addresses: r.addresses, label: r.label, createdAt: r.createdAt, createdById: r.createdById, inUse: r.id === used }));
  }

  async addEndpoint(a: ActorContext, raw: unknown) {
    const d = ListingInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const c = checkListing(d.data);
    if (!c.ok) throw new BadRequestException({ code: 'ENDPOINT_REFUSED', message: c.reason });
    const e = c.entry;
    const origin = entryOrigin(e);
    if (await this.prisma.aiLocalEndpoint.findUnique({ where: { scheme_host_port: { scheme: e.scheme, host: e.host, port: e.port } } })) {
      throw new ConflictException({ code: 'ALREADY_LISTED', message: `${origin} is already listed.` });
    }
    const row = await this.atomically(async (tx) => {
      const r = await tx.aiLocalEndpoint.create({ data: { scheme: e.scheme, host: e.host, port: e.port, addresses: e.addresses, label: e.label!, createdById: a.userId } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'AI_LOCAL_ENDPOINT_ADDED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent, tenantId: a.tenantId ?? undefined,
        resource: 'ai_local_endpoint', resourceId: r.id, meta: { origin, addresses: e.addresses, label: e.label },
      }) });
      return r;
    });
    return { id: row.id, origin, scheme: row.scheme, host: row.host, port: row.port, addresses: row.addresses, label: row.label, createdAt: row.createdAt, inUse: false };
  }

  async removeEndpoint(a: ActorContext, id: string) {
    const r = await this.prisma.aiLocalEndpoint.findUnique({ where: { id: String(id).slice(0, 64) } });
    if (!r) throw new NotFoundException({ code: 'NOT_FOUND', message: 'That endpoint is not listed.' });
    const inUse = (await this.listEndpoints()).some((x) => x.id === r.id && x.inUse);
    await this.atomically(async (tx) => {
      await tx.aiLocalEndpoint.delete({ where: { id: r.id } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'AI_LOCAL_ENDPOINT_REMOVED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent, tenantId: a.tenantId ?? undefined,
        resource: 'ai_local_endpoint', resourceId: r.id, meta: { origin: entryOrigin(r), addresses: r.addresses, label: r.label, inUse },
      }) });
    });
    // Nothing else changes: a provider saved on this endpoint stops being usable at once (its next call finds no listing).
    return { removed: true, inUse };
  }

  // ── Customers ─────────────────────────────────────────────────────────────

  async policy() {
    const s = await this.prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { customerDefault: true } });
    const customerDefault = s?.customerDefault ?? true;
    const customers = await this.prisma.customer.findMany({ orderBy: { name: 'asc' }, take: 2000, select: { id: true, name: true, aiPolicy: { select: { enabled: true, updatedAt: true } } } });
    return {
      configured: !!s, customerDefault,
      customers: customers.map((c) => ({ id: c.id, name: c.name, setting: c.aiPolicy ? c.aiPolicy.enabled : null, effective: c.aiPolicy ? c.aiPolicy.enabled : customerDefault, updatedAt: c.aiPolicy?.updatedAt ?? null })),
    };
  }

  /** Whether this change can switch AI on for someone (and so needs fresh authentication). */
  static enables(body: unknown): boolean {
    const v = (body as { enabled?: unknown } | null)?.enabled;
    return v !== false;
  }

  async setDefault(a: ActorContext, raw: unknown) {
    const d = DefaultInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const s = await this.prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { customerDefault: true } });
    if (!s) throw new ConflictException({ code: 'AI_NOT_CONFIGURED', message: 'Set up an AI provider first; the customer default belongs to it.' });
    await this.atomically(async (tx) => {
      await tx.aiSettings.update({ where: { id: 'singleton' }, data: { customerDefault: d.data.enabled } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'AI_CUSTOMER_DEFAULT_CHANGED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent, tenantId: a.tenantId ?? undefined,
        resource: 'ai_settings', resourceId: 'singleton', meta: { before: s.customerDefault, after: d.data.enabled },
      }) });
    });
    return this.policy();
  }

  async setCustomer(a: ActorContext, customerId: string, raw: unknown) {
    const d = PolicyInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const c = await this.prisma.customer.findUnique({ where: { id: String(customerId).slice(0, 64) }, select: { id: true, tenantId: true, aiPolicy: { select: { enabled: true } } } });
    if (!c) throw new NotFoundException({ code: 'NOT_FOUND', message: 'Customer not found.' });
    const s = await this.prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { customerDefault: true } });
    const before = c.aiPolicy ? c.aiPolicy.enabled : null;
    const after = d.data.enabled;
    const effective = after ?? s?.customerDefault ?? true;
    await this.atomically(async (tx) => {
      if (after === null) await tx.aiCustomerPolicy.deleteMany({ where: { customerId: c.id } });
      else await tx.aiCustomerPolicy.upsert({ where: { customerId: c.id }, create: { customerId: c.id, enabled: after, updatedById: a.userId }, update: { enabled: after, updatedById: a.userId } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'AI_CUSTOMER_POLICY_CHANGED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent, tenantId: c.tenantId ?? undefined, customerId: c.id,
        resource: 'customer', resourceId: c.id, meta: { before, after, effective },
      }) });
    });
    return { customerId: c.id, setting: after, effective };
  }
}
