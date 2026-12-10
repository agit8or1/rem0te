import { BadRequestException, ConflictException, ForbiddenException, Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RECOMMENDED_KEYS } from '../monitoring/engine';
import { SIGNED_STICKY_MS } from '../common/agent-identity';
import {
  isOptionalOnboardingStep, onboardingSteps, onboardingSummary, OPTIONAL_ONBOARDING_STEPS,
  type OnboardingFacts, type OnboardingSummary,
} from './onboarding-steps';

/** The most customers one summary read covers (the customers list). */
export const ONBOARDING_LIST_MAX = 500;

type Counts = Map<string, number>;
const asMap = (rows: Array<{ customerId: string | null; _count: { _all: number } }>): Counts =>
  new Map(rows.filter((r) => r.customerId).map((r) => [r.customerId as string, r._count._all]));

/**
 * Customer onboarding (0.104, UX P1-11). Reads counts only, each scoped to
 * the customer and, for devices, to the caller's own visibility rule
 * (`endpointVisibilityWhere`, the device list's). Judges the steps in
 * `onboarding-steps.ts`. The one write is the checklist's own state on the
 * customer row: skipped optional steps and whether it is put away, or a reset
 * of both. It changes no setting, so it needs no fresh sign-in; it is a
 * Platform Admin's or the customer's Business Owner's, and audited.
 */
@Injectable()
export class OnboardingService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  private mayChange(actor: ActorContext): boolean {
    return actor.isPlatformAdmin || this.acl.isBusinessOwner(actor);
  }

  /**
   * Counts for these customers; devices only through the caller's visibility rule, and only with computers:view.
   *
   * 0.174 (onb.first-customer, §164): also enrolment tokens; devices running
   * the signed agent (runsSignedAgent's rule, as a where: a signed heartbeat
   * inside SIGNED_STICKY_MS, else the channel the computer reports); monitors
   * that apply (enabled rules, global or scoped to the customer), for a
   * reader who may see alerts or configure monitoring; and, for someone who
   * sees every computer of the customer (a Platform Admin or its Business
   * Owner), alerts raised and patch policies, which are judged over all of
   * them. Anyone else gets null for those: unknown, never done.
   */
  private async facts(actor: ActorContext, ids: string[]) {
    const seeDevices = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    const seeMonitoring = this.acl.can(actor, CAP.ALERTS_VIEW) || this.acl.can(actor, CAP.MONITORING_CONFIGURE);
    const seeEverything = actor.isPlatformAdmin || (this.acl.isBusinessOwner(actor) && !actor.technician);
    const now = new Date();
    const inIds = { customerId: { in: ids } };
    const visible: Prisma.EndpointWhereInput = { AND: [inIds, { status: { not: 'ARCHIVED' } }, this.acl.endpointVisibilityWhere(actor)] };
    const signedWhere: Prisma.EndpointWhereInput = { OR: [{ signedSeenAt: { gte: new Date(now.getTime() - SIGNED_STICKY_MS) } }, { signedSeenAt: null, updateChannel: 'signed' }] };
    const recommended = [...RECOMMENDED_KEYS];
    const [tokens, signed, rules, alerts, policies, series] = await Promise.all([
      this.prisma.deviceClaimToken.groupBy({ by: ['customerId'], where: inIds, _count: { _all: true } }),
      seeDevices ? this.prisma.endpoint.groupBy({ by: ['customerId'], where: { AND: [visible, signedWhere] }, _count: { _all: true } }) : Promise.resolve(null),
      seeMonitoring ? this.prisma.monitorRule.findMany({ where: { enabled: true, OR: [{ scopeKey: 'global' }, { customerId: { in: ids } }] }, select: { customerId: true, key: true } }) : Promise.resolve(null),
      seeEverything ? this.prisma.monitorAlert.groupBy({ by: ['customerId'], where: inIds, _count: { _all: true } }) : Promise.resolve(null),
      seeEverything ? this.prisma.patchPolicy.groupBy({ by: ['customerId', 'status'], where: { ...inIds, revokedAt: null, status: { in: ['ACTIVE', 'AWAITING_APPROVAL'] } }, _count: { _all: true } }) : Promise.resolve(null),
      seeEverything ? this.prisma.patchPolicySeries.groupBy({ by: ['customerId'], where: { ...inIds, status: 'active' }, _count: { _all: true } }) : Promise.resolve(null),
    ]);
    const [sites, groups, keys, usable, devices, inventoried] = await Promise.all([
      this.prisma.site.groupBy({ by: ['customerId'], where: { ...inIds, isActive: true }, _count: { _all: true } }),
      this.prisma.endpointGroup.groupBy({ by: ['customerId'], where: inIds, _count: { _all: true } }),
      this.prisma.deploymentKey.groupBy({ by: ['customerId'], where: inIds, _count: { _all: true } }),
      // useCount < maxUses cannot be said in a Prisma where; read the few live keys and compare here.
      this.prisma.deploymentKey.findMany({ where: { ...inIds, revokedAt: null, expiresAt: { gt: now } }, select: { customerId: true, useCount: true, maxUses: true } }),
      seeDevices ? this.prisma.endpoint.groupBy({ by: ['customerId'], where: visible, _count: { _all: true } }) : Promise.resolve(null),
      seeDevices ? this.prisma.endpoint.groupBy({ by: ['customerId'], where: { AND: [visible, { inventory: { is: { collectedAt: { not: null } } } }] }, _count: { _all: true } }) : Promise.resolve(null),
    ]);
    const usableBy: Counts = new Map();
    for (const k of usable) if (k.useCount < k.maxUses) usableBy.set(k.customerId, (usableBy.get(k.customerId) ?? 0) + 1);
    const s = asMap(sites), g = asMap(groups), k = asMap(keys);
    const d = devices ? asMap(devices) : null, inv = inventoried ? asMap(inventoried) : null;
    const t = asMap(tokens as Array<{ customerId: string | null; _count: { _all: number } }>);
    const sg = signed ? asMap(signed) : null;
    const al = alerts ? asMap(alerts) : null;
    const se = series ? asMap(series) : null;
    const pol = (id: string, status: string) => (policies ?? []).find((p) => p.customerId === id && p.status === status)?._count._all ?? 0;
    const monitorsFor = (id: string) => {
      if (!rules) return null;
      const mine = rules.filter((r) => r.customerId === null || r.customerId === id);
      return { applying: mine.length, recommended: new Set(mine.filter((r) => recommended.includes(r.key)).map((r) => r.key)).size, recommendedTotal: recommended.length };
    };
    return (id: string, skipped: readonly string[]): OnboardingFacts => ({
      sites: s.get(id) ?? 0, groups: g.get(id) ?? 0, deploymentKeys: k.get(id) ?? 0, usableKeys: usableBy.get(id) ?? 0,
      devices: d ? d.get(id) ?? 0 : null, inventoried: inv ? inv.get(id) ?? 0 : null,
      enrolmentTokens: t.get(id) ?? 0, signed: sg ? sg.get(id) ?? 0 : null,
      monitors: monitorsFor(id), alertsRaised: al ? al.get(id) ?? 0 : null,
      patch: policies && se ? { active: pol(id, 'ACTIVE'), awaiting: pol(id, 'AWAITING_APPROVAL'), series: se.get(id) ?? 0 } : null,
      skipped,
    });
  }

  /** One customer's checklist. A customer out of scope is a 404 (assertBusinessInScope). */
  async status(actor: ActorContext, businessId: string) {
    await this.acl.assertBusinessInScope(actor, businessId);
    const row = await this.prisma.customer.findFirstOrThrow({ where: { id: businessId }, select: { onboardingSkipped: true, onboardingDismissedAt: true } });
    const f = (await this.facts(actor, [businessId]))(businessId, row.onboardingSkipped);
    const steps = onboardingSteps(f);
    return {
      steps, summary: onboardingSummary(steps),
      dismissed: !!row.onboardingDismissedAt,
      may: { change: this.mayChange(actor), deploymentKeys: actor.isPlatformAdmin },
    };
  }

  /** Every listable customer's summary, for the customers list. Same scope as GET /businesses. */
  async summaries(actor: ActorContext): Promise<Record<string, OnboardingSummary & { dismissed: boolean }>> {
    const scope = this.acl.resolveScope(actor);
    const rows = await this.prisma.customer.findMany({
      where: { ...(scope ? { id: scope } : {}), isArchived: false },
      select: { id: true, onboardingSkipped: true, onboardingDismissedAt: true },
      orderBy: { name: 'asc' }, take: ONBOARDING_LIST_MAX,
    });
    if (!rows.length) return {};
    const factsFor = await this.facts(actor, rows.map((r) => r.id));
    return Object.fromEntries(rows.map((r) => [r.id, { ...onboardingSummary(onboardingSteps(factsFor(r.id, r.onboardingSkipped))), dismissed: !!r.onboardingDismissedAt }]));
  }

  private async assertChange(actor: ActorContext, businessId: string) {
    await this.acl.assertBusinessInScope(actor, businessId);
    if (!this.mayChange(actor)) throw new ForbiddenException({ code: 'ONBOARDING_OWNER_ONLY', message: 'Only a Platform Admin or this customer\'s Business Owner can change its checklist.' });
  }

  private async record(actor: ActorContext, businessId: string, meta: Record<string, string | boolean>) {
    await this.audit.log({
      action: 'ONBOARDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
      customerId: businessId, resource: 'customer', resourceId: businessId, meta,
    });
  }

  /** Skip an optional step, or bring it back. A required or unknown step is refused before anything is read. */
  async setSkipped(actor: ActorContext, businessId: string, step: string, skipped: boolean) {
    if (!isOptionalOnboardingStep(step)) throw new BadRequestException({ code: 'STEP_NOT_OPTIONAL', message: 'Only an optional step can be skipped.' });
    await this.assertChange(actor, businessId);
    const changed = await this.prisma.$transaction(async (tx) => {
      const row = await tx.customer.findUniqueOrThrow({ where: { id: businessId }, select: { onboardingSkipped: true } });
      if (row.onboardingSkipped.includes(step) === skipped) return false;
      const next = OPTIONAL_ONBOARDING_STEPS.filter((s) => (s === step ? skipped : row.onboardingSkipped.includes(s)));
      const r = await tx.customer.updateMany({ where: { id: businessId, onboardingSkipped: { equals: row.onboardingSkipped } }, data: { onboardingSkipped: next } });
      if (r.count !== 1) throw new ConflictException({ code: 'ONBOARDING_CHANGED', message: 'Someone else changed this checklist at the same moment. Try again.' });
      return true;
    });
    if (changed) await this.record(actor, businessId, { op: skipped ? 'skip' : 'resume', step });
    return this.status(actor, businessId);
  }

  /** Put the checklist away, or show it again. */
  async setDismissed(actor: ActorContext, businessId: string, dismissed: boolean) {
    await this.assertChange(actor, businessId);
    const r = await this.prisma.customer.updateMany({
      where: { id: businessId, onboardingDismissedAt: dismissed ? null : { not: null } },
      data: { onboardingDismissedAt: dismissed ? new Date() : null },
    });
    if (r.count) await this.record(actor, businessId, { op: dismissed ? 'dismiss' : 'show' });
    return this.status(actor, businessId);
  }

  /** Start again: no step skipped, the checklist shown. Nothing the steps are judged from changes. */
  async reset(actor: ActorContext, businessId: string) {
    await this.assertChange(actor, businessId);
    const r = await this.prisma.customer.updateMany({
      where: { id: businessId, OR: [{ onboardingDismissedAt: { not: null } }, { NOT: { onboardingSkipped: { isEmpty: true } } }] },
      data: { onboardingSkipped: [], onboardingDismissedAt: null },
    });
    if (r.count) await this.record(actor, businessId, { op: 'reset' });
    return this.status(actor, businessId);
  }
}
