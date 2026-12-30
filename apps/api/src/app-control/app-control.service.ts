import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import type { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { AuditService } from '../audit/audit.service';
import { BlackoutService } from '../blackouts/blackout.service';
import { SecurityPoliciesService } from '../security-center/security-policies.service';
import { APPLOCKER_APPLY, APPLOCKER_ENFORCE, APPLOCKER_REFUSALS, APPLOCKER_UNPROVEN, APPLOCKER_ENFORCE_DESTRUCTIVE } from '../actions/catalog';
import {
  AL_COLLECTIONS, AL_COLLECTION_LABEL, AL_DEFAULT_COLLECTIONS, AL_MAX_RULES, AL_PATHS_FIXED, AL_PATH_INSTALLER, DEFAULT_RULES, RuleRow, composePolicy,
  type AlCollection,
} from '../actions/applocker-policy';
import { assertAssigned } from '../common/unassigned';
import { sanitizeProgramSigners } from '../endpoint-inventory/program-signers';
import { isWindowsPlatform } from '../common/platform';
import {
  AUDIT_DAYS, EVENTS_FRESH_MS, appliedRun, auditRead, contentKey, customerEvents, deviceState, eventViews, inventoryProposals, readiness, ruleFromEvent, wouldBlockTotals, type InventorySigner,
  type AppliedRun, type AuditRead, type ReviewFacts,
} from './app-control';

/**
 * Application control (0.269, §272, sec.application-control): AppLocker on
 * Windows, audit mode by default (the owner's decision of 2026-12-22).
 *
 *   - A customer's rule set: closed rule rows (publisher, path, hash) and the
 *     collections it covers, edited with security:configure and access to the
 *     whole customer. The policy XML is composed from the rows
 *     (actions/applocker-policy.ts); nobody sends XML.
 *   - Apply: windows.applocker.apply@1, every collection AuditOnly, one
 *     device per plan, made only by ActionsService.createPlan (access,
 *     readiness, containment, the actions pause, one at a time) and signed
 *     only by the approval signer after two approvers; never direct.
 *   - Enforce: windows.applocker.enforce@1, refused here unless the device
 *     holds the current audited policy (read back since), the audit period has
 *     passed, its events were collected after it, and a person recorded a
 *     review of them (AppControlReview). Rolled back by applying the
 *     audit-only policy again.
 *   - A blackout holds both: nothing that can block software is requested
 *     while one is in force for the customer.
 *
 * The device decides, from its own policy store, whether it may apply: it
 * refuses where an MDM, a domain Group Policy or anything but Rem0te sets
 * AppLocker, checks the delivered XML against its strict allowlist and the
 * signed hash, and succeeds only when the policy reads back as applied.
 * Here, a request is refused before any plan when the newest read already
 * shows another manager.
 */

const Reason = z.string().trim().min(3).max(500);
const WindowHours = z.number().int().min(1).max(8).default(2);
/** A maintenance window: up to a week ahead. The plan's window is then its own; a blackout in it is refused. */
const StartsIn = z.number().int().min(0).max(7 * 24 * 60).default(0);
const Id = z.string().regex(/^[a-z0-9]{20,40}$/);
const ApplyDto = z.object({ reason: Reason, windowHours: WindowHours, startsInMinutes: StartsIn }).strict();
const EnforceDto = z.object({ collections: z.array(z.enum(AL_COLLECTIONS)).min(1).max(5), reason: Reason, windowHours: WindowHours, startsInMinutes: StartsIn, acknowledge: z.literal(true) }).strict();
const ReviewDto = z.object({ note: z.string().trim().min(3).max(1000), auditedSha256: z.string().regex(/^[0-9a-f]{64}$/) }).strict();
const RuleSetDto = z.object({ customerId: Id.optional(), collections: z.array(z.enum(AL_COLLECTIONS)).min(1).max(5), auditDays: z.union([z.literal(7), z.literal(14), z.literal(30)]) }).strict();
const AddRuleDto = z.object({ customerId: Id.optional(), row: z.unknown() }).strict();
const FromEventDto = z.object({ endpointId: Id, key: z.string().regex(/^[0-9a-f]{24}$/), kind: z.enum(['publisher', 'hash']) }).strict();

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface AlAvailability { offered: boolean; possible: boolean; reason: string | null; fix: string | null }
const APPLOCKER_IDS = [APPLOCKER_APPLY.id, APPLOCKER_ENFORCE.id];

const bad = (issues: z.ZodIssue[]) => new BadRequestException({ code: 'INVALID_REQUEST', message: issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });

@Injectable()
export class AppControlService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly audit: AuditService,
    private readonly blackouts: BlackoutService,
    private readonly securityPolicies: SecurityPoliciesService,
  ) {}

  // ── The customer's rule set ───────────────────────────────────────────────

  /** The customer a request is about: a Platform Admin names one; anyone else gets their own (another is a 404). */
  private async customerFor(actor: ActorContext, asked: string | undefined | null) {
    const own = actor.technician?.businessId ?? actor.businessId ?? null;
    if (!actor.isPlatformAdmin && asked && asked !== own) throw new NotFoundException('Customer not found');
    const id = actor.isPlatformAdmin ? asked ?? null : own;
    if (!id) throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'Choose a customer.' });
    const c = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, tenantId: true } });
    if (!c) throw new NotFoundException('Customer not found');
    return c;
  }

  private mayConfigure(actor: ActorContext, customerId: string): boolean {
    return this.acl.can(actor, CAP.SECURITY_CONFIGURE) && this.securityPolicies.mayConfigure(actor, customerId);
  }

  private assertConfigure(actor: ActorContext, customerId: string) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!this.securityPolicies.mayConfigure(actor, customerId)) throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Changing application control needs access to every device of the customer.' });
  }

  /** The rule set and its rows, and the audit-only policy composed from them (null when there is none). */
  async ruleSet(customerId: string) {
    const set = await this.prisma.appControlRuleSet.findUnique({ where: { customerId } });
    const rows = await this.prisma.appControlRule.findMany({ where: { customerId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    const parsed = rows.map((r) => ({ id: r.id, source: r.source, createdAt: r.createdAt, parsed: RuleRow.safeParse(r.row) }));
    const good = parsed.filter((r) => r.parsed.success).map((r) => ({ id: r.id, source: r.source, createdAt: r.createdAt, row: (r.parsed as { data: RuleRow }).data }));
    const collections = (set?.collections ?? []) as AlCollection[];
    // Rows for a collection the set no longer covers are kept, and left out of the policy.
    const inPolicy = good.filter((r) => collections.includes(r.row.collection));
    const composed = set ? composePolicy(collections, inPolicy.map((r) => r.row)) : null;
    return {
      set: set ? { collections, auditDays: set.auditDays, revision: set.revision, updatedAt: set.updatedAt } : null,
      rows: good,
      unreadable: parsed.length - good.length,
      composed: composed && composed.ok ? { sha256: composed.sha256, bytes: composed.bytes, ruleCount: composed.ruleCount, rules: inPolicy.map((r) => r.row) } : null,
      problem: composed && !composed.ok ? composed.reason : null,
    };
  }

  /** Security → Application control: the rule set, each visible Windows device's state and readiness, and (with computers:event_logs) the would-have-been-blocked events. */
  async overview(actor: ActorContext, customerId: string | undefined, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_VIEW);
    const c = await this.customerFor(actor, customerId);
    const rs = await this.ruleSet(c.id);
    const where: Prisma.EndpointWhereInput = {
      AND: [this.acl.endpointVisibilityWhere(actor, c.id), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_VIEW), { status: 'ACTIVE', customerId: c.id }],
    };
    const eps = (await this.prisma.endpoint.findMany({ where, select: { id: true, name: true, hostname: true, platform: true, isOnline: true }, orderBy: { name: 'asc' }, take: 501 }))
      .filter((e) => isWindowsPlatform(e.platform));
    const ids = eps.slice(0, 500).map((e) => e.id);
    const facts = await this.deviceFacts(ids);
    const events = this.acl.can(actor, CAP.COMPUTERS_EVENT_LOGS);
    const devices = eps.slice(0, 500).map((e) => {
      const f = facts.get(e.id)!;
      const state = deviceState(f.read, f.last);
      const ready = readiness({ auditedSha256: rs.composed?.sha256 ?? null, auditDays: rs.set?.auditDays ?? 14, state, last: f.last, lastApply: f.lastApply(rs.composed?.sha256 ?? null), read: f.read, reviews: f.reviews, now });
      return {
        id: e.id, name: e.hostname ?? e.name, isOnline: e.isOnline, state, readiness: ready,
        readAt: f.read ? new Date(f.read.at).toISOString() : null, stale: !!f.read && now - f.read.at > EVENTS_FRESH_MS,
        wouldBlock: wouldBlockTotals(f.read),
      };
    });
    return {
      customer: { id: c.id, name: c.name },
      canConfigure: this.mayConfigure(actor, c.id),
      canReadEvents: events,
      truncated: eps.length > 500,
      catalog: catalogView(),
      ruleSet: rs,
      devices,
      events: events ? customerEvents(eps.slice(0, 500).map((e) => ({ endpointId: e.id, events: eventViews(facts.get(e.id)!.read, rs.rows) }))) : null,
      // 0.311 (§315): allow rules proposed from installed programs' signers and hashes (the inventory), checked again when added.
      inventory: inventoryProposals(await this.inventorySigners(ids), rs.rows, rs.set?.collections ?? []),
      unproven: APPLOCKER_UNPROVEN,
    };
  }

  /** 0.311 (§315): the inventory's program signers per device (program-signers.ts kept them to their fields). */
  private async inventorySigners(endpointIds: string[]): Promise<{ endpointId: string; signers: InventorySigner[] }[]> {
    if (!endpointIds.length) return [];
    const inv = await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: endpointIds } }, select: { endpointId: true, programSigners: true } });
    return inv.map((r) => ({ endpointId: r.endpointId, signers: sanitizeProgramSigners(r.programSigners) ?? [] })).filter((d) => d.signers.length > 0);
  }

  /** Create the rule set, or change its collections and audit period. */
  async saveRuleSet(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = RuleSetDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    const c = await this.customerFor(actor, p.data.customerId);
    this.assertConfigure(actor, c.id);
    const collections = AL_COLLECTIONS.filter((x) => p.data.collections.includes(x));
    assertFresh(freshMethod, { action: 'appcontrol.rules', message: 'The application-control rule set decides what every device it is applied to may run. Confirm it is you.' });
    const before = await this.prisma.appControlRuleSet.findUnique({ where: { customerId: c.id } });
    const revision = (before?.revision ?? 0) + 1;
    await this.audit.logOrFail({ action: 'APP_CONTROL_RULES_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId ?? undefined, customerId: c.id, resource: 'app_control_rule_set', resourceId: c.id, meta: { change: before ? 'settings' : 'created', collections, auditDays: p.data.auditDays, revision } });
    await this.prisma.appControlRuleSet.upsert({
      where: { customerId: c.id },
      create: { customerId: c.id, tenantId: c.tenantId, collections, auditDays: p.data.auditDays, updatedById: actor.userId },
      update: { collections, auditDays: p.data.auditDays, revision, updatedById: actor.userId, updatedAt: new Date() },
    });
    return this.ruleSet(c.id);
  }

  private async storeRule(actor: ActorContext, customer: { id: string; tenantId: string | null }, row: RuleRow, source: 'manual' | 'event', extra: Record<string, unknown> = {}) {
    const set = await this.prisma.appControlRuleSet.findUnique({ where: { customerId: customer.id } });
    if (!set) throw new ConflictException({ code: 'NO_RULE_SET', message: 'Create the rule set first (choose its collections).' });
    if (!set.collections.includes(row.collection)) throw new BadRequestException({ code: 'COLLECTION_NOT_COVERED', message: `The rule set does not cover ${row.collection}; add the collection first.` });
    const key = contentKey(row);
    if (await this.prisma.appControlRule.findUnique({ where: { customerId_contentKey: { customerId: customer.id, contentKey: key } }, select: { id: true } })) {
      throw new ConflictException({ code: 'RULE_EXISTS', message: 'The rule set already has this rule.' });
    }
    const count = await this.prisma.appControlRule.count({ where: { customerId: customer.id } });
    if (count >= AL_MAX_RULES) throw new ConflictException({ code: 'TOO_MANY_RULES', message: `A rule set holds at most ${AL_MAX_RULES} rules (the signed plan carries them all).` });
    const existing = await this.prisma.appControlRule.findMany({ where: { customerId: customer.id }, select: { row: true } });
    const rows = [...existing.map((e) => e.row), row].filter((r) => set.collections.includes((r as { collection?: string }).collection ?? ''));
    const check = composePolicy(set.collections, rows);
    if (!check.ok) throw new BadRequestException({ code: 'RULE_NOT_ALLOWED', message: check.reason });
    await this.audit.logOrFail({ action: 'APP_CONTROL_RULES_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: customer.tenantId ?? undefined, customerId: customer.id, resource: 'app_control_rule_set', resourceId: customer.id, meta: { change: 'rule_added', kind: row.kind, collection: row.collection, ruleAction: row.action, source, contentKey: key, revision: set.revision + 1, ...extra } });
    const [created] = await this.prisma.$transaction([
      this.prisma.appControlRule.create({ data: { customerId: customer.id, tenantId: customer.tenantId, kind: row.kind, collection: row.collection, action: row.action, row: row as unknown as Prisma.InputJsonValue, contentKey: key, source, createdById: actor.userId } }),
      this.prisma.appControlRuleSet.update({ where: { customerId: customer.id }, data: { revision: { increment: 1 }, updatedById: actor.userId, updatedAt: new Date() } }),
    ]);
    return created;
  }

  /** Add one rule row of a closed kind. */
  async addRule(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = AddRuleDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    const c = await this.customerFor(actor, p.data.customerId);
    this.assertConfigure(actor, c.id);
    const row = RuleRow.safeParse(p.data.row);
    if (!row.success) throw new BadRequestException({ code: 'RULE_NOT_ALLOWED', message: `Only publisher, path (safe locations, allow) and hash rules: ${row.error.issues[0]?.message ?? 'invalid'}.` });
    assertFresh(freshMethod, { action: 'appcontrol.rules', message: 'The application-control rule set decides what every device it is applied to may run. Confirm it is you.' });
    const r = await this.storeRule(actor, c, row.data, 'manual');
    return { id: r.id, ruleSet: await this.ruleSet(c.id) };
  }

  /** Remove one rule (it leaves a device only with the next approved apply). */
  async removeRule(actor: ActorContext, id: string, freshMethod: string | null) {
    const r = await this.prisma.appControlRule.findUnique({ where: { id } });
    const own = actor.technician?.businessId ?? actor.businessId ?? null;
    if (!r || (!actor.isPlatformAdmin && r.customerId !== own)) throw new NotFoundException('Rule not found');
    const c = await this.customerFor(actor, r.customerId);
    this.assertConfigure(actor, c.id);
    assertFresh(freshMethod, { action: 'appcontrol.rules', message: 'The application-control rule set decides what every device it is applied to may run. Confirm it is you.' });
    await this.audit.logOrFail({ action: 'APP_CONTROL_RULES_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId ?? undefined, customerId: c.id, resource: 'app_control_rule_set', resourceId: c.id, meta: { change: 'rule_removed', kind: r.kind, collection: r.collection, ruleAction: r.action, contentKey: r.contentKey } });
    await this.prisma.$transaction([
      this.prisma.appControlRule.delete({ where: { id } }),
      this.prisma.appControlRuleSet.update({ where: { customerId: c.id }, data: { revision: { increment: 1 }, updatedById: actor.userId, updatedAt: new Date() } }),
    ]);
    return this.ruleSet(c.id);
  }

  /** Turn a device's would-have-been-blocked event into an allow rule. The event is read again from the device's newest audit, never taken from the request. */
  async ruleFromEvent(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = FromEventDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    await this.acl.assertEndpointInScope(actor, p.data.endpointId, 'computers:event_logs');
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: p.data.endpointId }, select: { customerId: true } });
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const c = await this.customerFor(actor, ep.customerId);
    this.assertConfigure(actor, c.id);
    const facts = (await this.deviceFacts([p.data.endpointId])).get(p.data.endpointId)!;
    const rs = await this.ruleSet(c.id);
    const ev = eventViews(facts.read, rs.rows).find((e) => e.key === p.data.key);
    if (!ev) throw new NotFoundException({ code: 'EVENT_NOT_FOUND', message: 'That event is not in the device\'s newest audit read.' });
    const row = ruleFromEvent(ev, p.data.kind);
    const ok = row ? RuleRow.safeParse(row) : null;
    if (!row || !ok?.success) throw new BadRequestException({ code: 'EVENT_CANNOT_BECOME_RULE', message: p.data.kind === 'publisher' ? 'This file is not signed with a publisher Rem0te can name exactly; use a hash rule.' : 'The device did not report this file\'s hash.' });
    assertFresh(freshMethod, { action: 'appcontrol.rules', message: 'The application-control rule set decides what every device it is applied to may run. Confirm it is you.' });
    const r = await this.storeRule(actor, c, ok.data, 'event', { endpointId: p.data.endpointId, eventId: ev.eventId, auditRunId: facts.read?.runId ?? null });
    return { id: r.id, row: ok.data, ruleSet: await this.ruleSet(c.id) };
  }

  // ── One device ────────────────────────────────────────────────────────────

  /** The newest audit read, the runs of both actions and the reviews, per device. */
  private async deviceFacts(endpointIds: string[]) {
    const out = new Map<string, { read: AuditRead | null; last: AppliedRun | null; runs: AppliedRun[]; reviews: ReviewFacts[]; lastApply: (sha: string | null) => AppliedRun | null }>();
    if (!endpointIds.length) return out;
    const reads = await this.prisma.diagnosticRun.findMany({
      where: { endpointId: { in: endpointIds }, key: 'app_control_audit', status: 'COMPLETED', completedAt: { not: null } },
      orderBy: { completedAt: 'desc' }, distinct: ['endpointId'], select: { id: true, endpointId: true, result: true, completedAt: true, truncated: true },
    });
    const targets = await this.prisma.actionTarget.findMany({
      where: { endpointId: { in: endpointIds }, status: 'SUCCEEDED', job: { actionId: { in: APPLOCKER_IDS } } },
      orderBy: { createdAt: 'desc' }, take: 20 * endpointIds.length,
      select: { endpointId: true, jobId: true, result: true, resultAt: true, createdAt: true, job: { select: { actionId: true, params: true } } },
    });
    const reviews = await this.prisma.appControlReview.findMany({ where: { endpointId: { in: endpointIds } }, orderBy: { createdAt: 'desc' }, take: 10 * endpointIds.length });
    for (const id of endpointIds) {
      const r = reads.find((x) => x.endpointId === id);
      const runs = targets.filter((t) => t.endpointId === id)
        .map((t) => appliedRun(t.jobId, (t.resultAt ?? t.createdAt).getTime(), t.job.actionId, t.job.params, t.result))
        .filter((x): x is AppliedRun => !!x).sort((a, b) => b.at - a.at);
      const read = r?.completedAt ? auditRead(r.id, r.completedAt.getTime(), r.result) : null;
      // A stored result cut to its cap lists fewer groups than the device read: said as capped.
      if (read && r?.truncated) read.events.capped = true;
      out.set(id, {
        read, runs, last: runs[0] ?? null,
        reviews: reviews.filter((v) => v.endpointId === id).map((v) => ({ id: v.id, auditedSha256: v.auditedSha256, eventsAt: v.eventsAt.getTime(), createdAt: v.createdAt.getTime(), reviewedById: v.reviewedById, wouldBlock: v.wouldBlock, note: v.note })),
        // The audit is counted from the first apply of the run of this audited policy that is still unbroken (no other policy applied since): re-applying the same policy, or enforcing and returning to audit mode, does not restart it.
        lastApply: (sha) => {
          if (!sha) return null;
          let found: AppliedRun | null = null;
          for (const run of runs) {
            if (run.auditedSha256 !== sha) break;
            if (run.action === 'apply') found = run;
          }
          return found;
        },
      });
    }
    return out;
  }

  private async endpoint(actor: ActorContext, endpointId: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  /** Whether this person can ask for it on this device now, and why not. createPlan checks all of it again. */
  async availability(actor: ActorContext, ep: Ep, approval: 'direct' | 'signed' | null, actionKey: string): Promise<AlAvailability> {
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true } });
    // Not drawn: a device that is not Windows, someone who may not configure the customer's security, or whose access has no higher-risk requests on it.
    if (!isWindowsPlatform(full?.platform) || !this.mayConfigure(actor, ep.customerId!)) return { offered: false, possible: false, reason: null, fix: null };
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, possible: false, reason: null, fix: null };
    const no = (reason: string, fix: string | null = null): AlAvailability => ({ offered: true, possible: false, reason, fix });
    if (!d.ok) return no(d.message);
    const notReady = this.actions.readiness(ep, actionKey);
    if (notReady) return no(notReady, /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.269.' : /legacy agent/i.test(notReady) ? 'Switch this device to the signed channel first.' : null);
    if (!full?.isOnline) return no('The device is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    if (approval === 'direct') return no('This customer is in direct mode on the approval signer. Application control always needs two approvers, so it is not requested in direct mode.', 'Ask the signer\'s operator to put this customer in signed mode.');
    for (const id of APPLOCKER_IDS) {
      const blocking = await this.actions.blocking(ep.id, id);
      if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier application-control change on this device has an uncertain outcome.' : `An application-control change on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Check the device and reconcile it on the Actions tab first.' : 'Wait for it to finish, or cancel it on the Actions tab.');
    }
    return { offered: true, possible: true, reason: null, fix: null };
  }

  /** The device's Security tab card and the device panel of the customer page. */
  async device(actor: ActorContext, endpointId: string, now = Date.now()) {
    const ep = await this.endpoint(actor, endpointId);
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true } });
    const facts = (await this.deviceFacts([ep.id])).get(ep.id)!;
    const seesSecurity = this.acl.canOnEndpoint(actor, ep.id, [CAP.SECURITY_VIEW]);
    // Not drawn on a device that is not Windows, or for someone who sees neither the Security & Compliance Center nor any run.
    if (!isWindowsPlatform(full?.platform) || (!seesSecurity && !facts.runs.length)) return { offered: false };
    const rs = seesSecurity ? await this.ruleSet(ep.customerId!) : null;
    const state = deviceState(facts.read, facts.last);
    const sha = rs?.composed?.sha256 ?? null;
    const ready = readiness({ auditedSha256: sha, auditDays: rs?.set?.auditDays ?? 14, state, last: facts.last, lastApply: facts.lastApply(sha), read: facts.read, reviews: facts.reviews, now });
    const approval = await this.actions.approvalModeFor(actor, ep.id);
    const apply = await this.availability(actor, ep, approval, `${APPLOCKER_APPLY.id}@${APPLOCKER_APPLY.version}`);
    const enforce = await this.availability(actor, ep, approval, `${APPLOCKER_ENFORCE.id}@${APPLOCKER_ENFORCE.version}`);
    const canEvents = this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_EVENT_LOGS]);
    const jobs = await this.prisma.actionTarget.findMany({
      where: { endpointId: ep.id, job: { actionId: { in: APPLOCKER_IDS } } }, orderBy: { createdAt: 'desc' }, take: 10,
      select: { jobId: true, status: true, statusReason: true, outcome: true, result: true, resultAt: true, createdAt: true, reconciledAt: true, job: { select: { status: true, actionId: true, params: true } } },
    });
    const enforcedRun = facts.last?.action === 'enforce' ? facts.last : null;
    return {
      offered: true,
      customerId: ep.customerId,
      canConfigure: this.mayConfigure(actor, ep.customerId!),
      state,
      readAt: facts.read ? new Date(facts.read.at).toISOString() : null,
      stale: !!facts.read && now - facts.read.at > EVENTS_FRESH_MS,
      ruleSet: rs ? { present: !!rs.set, collections: rs.set?.collections ?? [], auditDays: rs.set?.auditDays ?? null, revision: rs.set?.revision ?? null, sha256: sha, ruleCount: rs.composed?.ruleCount ?? null, problem: rs.problem } : null,
      applied: facts.last ? { jobId: facts.last.jobId, at: new Date(facts.last.at).toISOString(), action: facts.last.action, policySha256: facts.last.policySha256, auditedSha256: facts.last.auditedSha256, enforce: facts.last.enforce, current: !!sha && facts.last.auditedSha256 === sha } : null,
      readiness: { ...ready, auditEndsAt: ready.auditEndsAt ? new Date(ready.auditEndsAt).toISOString() : null, auditFrom: ready.auditFrom ? { jobId: ready.auditFrom.jobId, at: new Date(ready.auditFrom.at).toISOString() } : null },
      wouldBlock: wouldBlockTotals(facts.read),
      events: canEvents ? eventViews(facts.read, rs?.rows ?? []) : null,
      eventsCapped: canEvents ? facts.read?.events.capped ?? false : null,
      reviews: facts.reviews.slice(0, 5).map((r) => ({ ...r, eventsAt: new Date(r.eventsAt).toISOString(), createdAt: new Date(r.createdAt).toISOString() })),
      apply: { ...apply, approval },
      enforce: { ...enforce, approval },
      // Return to audit mode: the enforced run's own rules, in audit mode, through the apply action.
      rollback: enforcedRun ? { jobId: enforcedRun.jobId, auditedSha256: enforcedRun.auditedSha256, enforce: enforcedRun.enforce } : null,
      action: {
        apply: { title: APPLOCKER_APPLY.title, warnings: APPLOCKER_APPLY.warnings, acknowledge: APPLOCKER_APPLY.acknowledge, doesNotProve: APPLOCKER_APPLY.doesNotProve },
        enforce: { title: APPLOCKER_ENFORCE.title, warnings: APPLOCKER_ENFORCE.warnings, acknowledge: APPLOCKER_ENFORCE.acknowledge, doesNotProve: APPLOCKER_ENFORCE.doesNotProve, destructive: APPLOCKER_ENFORCE_DESTRUCTIVE },
      },
      unproven: APPLOCKER_UNPROVEN,
      jobs: jobs.map((t) => {
        const r = (t.result ?? null) as { reason?: string; detail?: string } | null;
        return {
          jobId: t.jobId, action: t.job.actionId === APPLOCKER_ENFORCE.id ? 'enforce' : 'apply', jobStatus: t.job.status, status: t.status, outcome: t.outcome,
          reason: r?.reason ?? t.statusReason ?? null, detail: r?.detail ?? null, explanation: r?.reason ? APPLOCKER_REFUSALS[r.reason] ?? null : null,
          at: t.resultAt ?? t.createdAt, reconciledAt: t.reconciledAt,
        };
      }),
    };
  }

  /** Called after the request's own fresh confirmation (appcontrol.apply / appcontrol.enforce). */
  private async preflight(actor: ActorContext, endpointId: string, actionKey: string) {
    const ep = await this.endpoint(actor, endpointId);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const st = await this.availability(actor, ep, approval, actionKey);
    if (!st.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Application control is not available to you on this device: it needs a Windows device, security:configure with access to the whole customer, and permission to request higher-risk actions on it.' });
    if (!st.possible) throw new ConflictException({ code: 'APP_CONTROL_NOT_POSSIBLE', message: st.reason ?? 'Application control is not available for this device.', fix: st.fix });
    return ep;
  }

  /** A blackout in force at any time of the plan's window holds application control too. */
  private async assertNoBlackout(customerId: string, startsInMinutes: number, windowHours: number) {
    const from = new Date(Date.now() + startsInMinutes * 60_000);
    for (const at of [from, new Date(from.getTime() + windowHours * 3600_000 - 1)]) {
      const bo = await this.blackouts.activeFor(customerId, at);
      if (bo) throw new ConflictException({ code: 'BLACKOUT_ACTIVE', message: `The blackout "${bo.name}" holds changes for this customer until ${bo.endsAt.toISOString()}; application control is not requested into it.`, blackoutId: bo.id, endsAt: bo.endsAt });
    }
  }

  /** Refused before any plan where the newest read shows another manager: never fought. */
  private refuseManagedElsewhere(read: AuditRead | null, last: AppliedRun | null) {
    const s = deviceState(read, last);
    if (['mdm', 'domain_gpo', 'other_manager', 'local'].includes(s.managedBy)) throw new ConflictException({ code: 'APPLOCKER_MANAGED_ELSEWHERE', message: s.managedWords });
  }

  /** windows.applocker.apply@1: the customer's current rule set, audit only. */
  async apply(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    await this.endpoint(actor, endpointId);
    const p = ApplyDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    assertFresh(freshMethod, { action: 'appcontrol.apply', message: 'Confirm it is you to ask for application control to be applied on this device.' });
    const ep = await this.preflight(actor, endpointId, `${APPLOCKER_APPLY.id}@${APPLOCKER_APPLY.version}`);
    const rs = await this.ruleSet(ep.customerId!);
    if (!rs.set || !rs.composed) throw new ConflictException({ code: 'NO_RULE_SET', message: rs.problem ? `The rule set cannot be composed: ${rs.problem}` : 'This customer has no rule set yet.' });
    const facts = (await this.deviceFacts([ep.id])).get(ep.id)!;
    this.refuseManagedElsewhere(facts.read, facts.last);
    await this.assertNoBlackout(ep.customerId!, p.data.startsInMinutes, p.data.windowHours);
    const params = { collections: rs.set.collections, rules: rs.composed.rules, policySha256: rs.composed.sha256, policyBytes: rs.composed.bytes };
    const job = await this.actions.createPlan(actor, {
      action: APPLOCKER_APPLY, endpointIds: [ep.id], params, reason: p.data.reason,
      startsInMinutes: p.data.startsInMinutes, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }

  /** Return to audit mode: the enforced run's own rules, all AuditOnly, through windows.applocker.apply@1. */
  async auditMode(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    await this.endpoint(actor, endpointId);
    const p = ApplyDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    assertFresh(freshMethod, { action: 'appcontrol.apply', message: 'Confirm it is you to ask for application control to be applied on this device.' });
    const ep = await this.preflight(actor, endpointId, `${APPLOCKER_APPLY.id}@${APPLOCKER_APPLY.version}`);
    const facts = (await this.deviceFacts([ep.id])).get(ep.id)!;
    const run = facts.last;
    if (!run || run.action !== 'enforce') throw new ConflictException({ code: 'NOT_ENFORCED', message: 'Rem0te has not enforced application control on this device, so there is nothing to return to audit mode.' });
    const c = composePolicy(run.collections, run.rules);
    if (!c.ok || c.sha256 !== run.auditedSha256) throw new ConflictException({ code: 'NOT_ENFORCED', message: 'The enforced run\'s policy cannot be recomposed; return to audit mode at the device.' });
    await this.assertNoBlackout(ep.customerId!, p.data.startsInMinutes, p.data.windowHours);
    const job = await this.actions.createPlan(actor, {
      action: APPLOCKER_APPLY, endpointIds: [ep.id], params: { collections: run.collections, rules: run.rules, policySha256: c.sha256, policyBytes: c.bytes },
      reason: p.data.reason, startsInMinutes: p.data.startsInMinutes, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }

  /** Record a review of the device's would-have-been-blocked events, after its audit period. */
  async review(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null, now = Date.now()) {
    const ep = await this.endpoint(actor, endpointId);
    const p = ReviewDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    if (!this.mayConfigure(actor, ep.customerId!)) throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Recording a review needs security:configure with access to the whole customer.' });
    // The reviewer must be able to read what they review.
    if (!this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_EVENT_LOGS])) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Reviewing the events needs computers:event_logs on this device.' });
    const rs = await this.ruleSet(ep.customerId!);
    const sha = rs.composed?.sha256 ?? null;
    if (!sha || sha !== p.data.auditedSha256) throw new ConflictException({ code: 'RULE_SET_CHANGED', message: 'The rule set has changed since this page was loaded. Reload it and review again.' });
    const facts = (await this.deviceFacts([ep.id])).get(ep.id)!;
    const state = deviceState(facts.read, facts.last);
    const lastApply = facts.lastApply(sha);
    const ready = readiness({ auditedSha256: sha, auditDays: rs.set!.auditDays, state, last: facts.last, lastApply, read: facts.read, reviews: [], now });
    if (ready.state !== 'needs_review') throw new ConflictException({ code: 'REVIEW_NOT_DUE', message: ready.state === 'auditing' || ready.state === 'needs_events' || ready.state === 'not_applied' || ready.state === 'outdated' || ready.state === 'managed_elsewhere' || ready.state === 'unknown' || ready.state === 'no_rule_set' ? ready.words : 'A review is recorded once, after the audit period and a fresh events read.' });
    assertFresh(freshMethod, { action: 'appcontrol.enforce', message: 'Recording this review allows enforcement to be requested. Confirm it is you.' });
    const totals = wouldBlockTotals(facts.read);
    const c = await this.prisma.customer.findUnique({ where: { id: ep.customerId! }, select: { tenantId: true } });
    const id = randomBytes(12).toString('hex');
    await this.audit.logOrFail({ action: 'APP_CONTROL_REVIEW_RECORDED', actorId: actor.userId, actorIp: actor.ip, tenantId: c?.tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: ep.id, meta: { reviewId: id, auditedSha256: sha, applyJobId: lastApply!.jobId, eventsRunId: facts.read!.runId, wouldBlock: totals.events, wouldBlockGroups: totals.groups } });
    await this.prisma.appControlReview.create({
      data: {
        id, tenantId: c?.tenantId ?? null, customerId: ep.customerId!, endpointId: ep.id, auditedSha256: sha, applyJobId: lastApply!.jobId, auditFrom: new Date(lastApply!.at),
        eventsRunId: facts.read!.runId, eventsAt: new Date(facts.read!.at), wouldBlock: totals.events, wouldBlockGroups: totals.groups, note: p.data.note, reviewedById: actor.userId,
      },
    });
    return this.device(actor, endpointId, now);
  }

  /** windows.applocker.enforce@1: only after the audit period and a recorded review. */
  async enforce(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null, now = Date.now()) {
    await this.endpoint(actor, endpointId);
    const p = EnforceDto.safeParse(raw);
    if (!p.success) throw bad(p.error.issues);
    assertFresh(freshMethod, { action: 'appcontrol.enforce', message: 'Confirm it is you to ask for application control to be enforced on this device.' });
    const ep = await this.preflight(actor, endpointId, `${APPLOCKER_ENFORCE.id}@${APPLOCKER_ENFORCE.version}`);
    const rs = await this.ruleSet(ep.customerId!);
    if (!rs.set || !rs.composed) throw new ConflictException({ code: 'NO_RULE_SET', message: 'This customer has no rule set yet.' });
    const facts = (await this.deviceFacts([ep.id])).get(ep.id)!;
    this.refuseManagedElsewhere(facts.read, facts.last);
    const state = deviceState(facts.read, facts.last);
    const ready = readiness({ auditedSha256: rs.composed.sha256, auditDays: rs.set.auditDays, state, last: facts.last, lastApply: facts.lastApply(rs.composed.sha256), read: facts.read, reviews: facts.reviews, now });
    if (ready.state !== 'ready' && ready.state !== 'enforced') throw new ConflictException({ code: 'ENFORCEMENT_NOT_READY', state: ready.state, message: ready.words });
    const enforce = AL_COLLECTIONS.filter((x) => p.data.collections.includes(x));
    if (!enforce.every((x) => rs.set!.collections.includes(x))) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'collections: only collections the rule set covers.' });
    await this.assertNoBlackout(ep.customerId!, p.data.startsInMinutes, p.data.windowHours);
    const c = composePolicy(rs.set.collections, rs.composed.rules, enforce);
    if (!c.ok) throw new ConflictException({ code: 'NO_RULE_SET', message: c.reason });
    const job = await this.actions.createPlan(actor, {
      action: APPLOCKER_ENFORCE, endpointIds: [ep.id],
      params: { collections: rs.set.collections, rules: rs.composed.rules, enforce, auditedSha256: rs.composed.sha256, policySha256: c.sha256, policyBytes: c.bytes },
      reason: p.data.reason, startsInMinutes: p.data.startsInMinutes, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }
}

/** What the rule editor offers: closed lists only. */
export function catalogView() {
  return {
    collections: AL_COLLECTIONS.map((id) => ({ id, label: AL_COLLECTION_LABEL[id], default: AL_DEFAULT_COLLECTIONS.includes(id) })),
    paths: [...AL_PATHS_FIXED, AL_PATH_INSTALLER, '%PROGRAMFILES%\\<folder>\\*'],
    principals: [{ id: 'everyone', label: 'Everyone' }, { id: 'administrators', label: 'Administrators' }],
    auditDays: AUDIT_DAYS,
    maxRules: AL_MAX_RULES,
    defaults: AL_COLLECTIONS.map((c) => ({ collection: c, rules: DEFAULT_RULES[c].map((d) => ({ name: d.name, principal: d.principal, what: d.kind === 'path' ? d.path : 'any signed file' })) })),
  };
}
