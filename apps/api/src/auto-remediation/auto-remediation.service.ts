import { BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException, OnModuleInit, ServiceUnavailableException } from '@nestjs/common';
import { Prisma, type AutoRemediationAttempt, type AutoRemediationRule, type MonitorAlert } from '@prisma/client';
import { randomBytes } from 'crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { AGENT_REMOVE, DIRECT, SCRIPT_RUN, SERVICE_CONTROL, SERVICE_START, serviceRefusal, type CatalogAction } from '../actions/catalog';
import {
  LIMITS, MAX_REMEDIATION_DAYS, REMEDIATION_PLAN_MINUTES, REMEDIATION_SCHEMA, RemediationDoc, RemediationLimits, SERVICE_TASK_OPS, SEVERITIES, MONITOR_KEY_RE,
  limitsInWords, remediationDigest, remediationTaskInWords, ruleRisk, scopeInWords, triggerInWords, triggerMatches, validateRemediationDoc,
  type RemediationTask,
} from '../actions/remediation-rule';
import { ContainmentService } from '../containment/containment.service';
import { BlackoutService } from '../blackouts/blackout.service';
import { GroupMembershipService } from '../group-policy/membership.service';
import { ScriptRunService } from '../script-run/script-run.service';
import { MonitoringService } from '../monitoring/monitoring.service';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { AlertEventsService } from '../monitoring/alert-events.service';
import { suppressionFor } from '../monitoring/engine';
import { judgeRecovery, remediationOutcome } from '../monitoring/recovery-verify';
import { connectivityOf } from '../common/connectivity';
import { identityDigest } from '../enrollment/enrolment-identity';

/**
 * Automatic remediation (0.266, §269, au.remediation, docs/auto-remediation.md).
 *
 * A rule says "when this monitor (or an alert of these kinds, at least this
 * severity) is open on a computer in this scope, run this catalog action with
 * these exact parameters". Its document (actions/remediation-rule.ts) is
 * approved once on the approval signer — by as many approvers as the action's
 * risk needs — or activated there in direct mode. After that the signer signs
 * each remediation plan itself, within the rule and its limits, counted from
 * its own ledger.
 *
 * This service proposes rules, mirrors their status, switches their mode,
 * revokes them, and runs one step of the monitoring sweep (so
 * MONITOR_SWEEP=off stops it with the rest): for each customer that turned
 * automatic remediation on (off by default), each open alert a rule matches
 * on a computer in its scope is checked against every safety rule here
 * first — offboarding, maintenance windows, the actions pause, blackouts,
 * offline, cooldown and rate limits, attempts per alert — and then, in live
 * mode, asked for through ActionsService.createPlan on the author's behalf:
 * the same path, scope, access level, containment, readiness and
 * one-at-a-time checks as any other request. In dry-run mode (the default)
 * nothing is asked; what would have run is recorded.
 *
 * An attempt succeeds only when the monitor clears the alert within the
 * rule's verification window after the action's result — never because the
 * action exited 0. After the rule's attempts, the alert is left open for a
 * person, with the attempts listed on it.
 *
 * It signs nothing and has no approve route.
 */

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const RuleIdRe = /^[a-f0-9]{32}$/;
const KIND = z.string().regex(/^[A-Z][A-Z_]{2,39}$/);

const TaskDto = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('spooler_start') }).strict(),
  z.object({ kind: z.literal('service'), service: z.string().trim().min(1).max(64), displayName: z.string().trim().min(1).max(256), op: z.enum(SERVICE_TASK_OPS) }).strict(),
  z.object({ kind: z.literal('script'), scriptVersionId: Id, parameters: z.record(z.string(), z.unknown()).default({}), timeoutMinutes: z.number().int() }).strict(),
]);
const ScopeDto = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('business') }).strict(),
  z.object({ kind: z.literal('site'), siteId: Id }).strict(),
  z.object({ kind: z.literal('group'), groupId: Id }).strict(),
  z.object({ kind: z.literal('computers'), endpointIds: z.array(Id).min(1).max(25) }).strict(),
]);
export const CreateRuleDto = z.object({
  businessId: Id,
  name: z.string().trim().min(3).max(120),
  trigger: z.object({ monitorKey: z.string().regex(MONITOR_KEY_RE).nullable().default(null), kinds: z.array(KIND).max(5).default([]), minSeverity: z.enum(SEVERITIES).default('WARNING') }).strict(),
  scope: ScopeDto,
  workstationsOnly: z.boolean().default(false),
  task: TaskDto,
  limits: RemediationLimits.default({ cooldownMinutes: 30, maxAttemptsPerAlert: 2, maxPerHour: 5, maxPerDevicePerDay: 4 }),
  verifyMinutes: z.number().int().min(LIMITS.verifyMinutes.min).max(LIMITS.verifyMinutes.max).default(10),
  expiresInDays: z.number().int().min(1).max(MAX_REMEDIATION_DAYS).default(30),
  reason: z.string().trim().min(3).max(500),
}).strict();
const ReasonDto = z.object({ reason: z.string().trim().min(3).max(300) }).strict();
const ModeDto = z.object({ mode: z.enum(['dry_run', 'live']) }).strict();
const SettingDto = z.object({ businessId: Id, enabled: z.boolean() }).strict();

/** Attempt states (migration 0214's check). */
export const ATTEMPT_STATES = ['dry_run', 'skipped', 'refused', 'running', 'verifying', 'cleared', 'not_cleared', 'failed', 'escalated'] as const;
/** A run still waiting for the computer or the monitor. */
const OPEN_RUN = ['running', 'verifying'];
/** A run that ended without clearing the alert. */
const FAILED_RUN = ['not_cleared', 'failed'];
/** An action target that ended without the action succeeding. */
const TARGET_FAILED = ['FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'UNKNOWN', 'CANCELED'];
const JOB_DEAD = ['REJECTED', 'CANCELED', 'EXPIRED'];
/** A removal that is waiting, running or done: the computer is leaving. */
const REMOVAL_LIVE = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED', 'SUCCEEDED', 'UNKNOWN'] as const;
/** Alerts each pass looks at, newest first. */
const PASS_ALERTS = 500;

type Rule = AutoRemediationRule & { doc: RemediationDoc };
type AlertRow = Pick<MonitorAlert, 'id' | 'tenantId' | 'customerId' | 'siteId' | 'endpointId' | 'ruleKey' | 'kind' | 'severity' | 'state' | 'parentId' | 'title'> & { parent: { state: string } | null };

@Injectable()
export class AutoRemediationService implements OnModuleInit {
  private readonly logger = new Logger('AutoRemediation');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly containment: ContainmentService,
    private readonly blackouts: BlackoutService,
    private readonly membership: GroupMembershipService,
    private readonly scripts: ScriptRunService,
    private readonly monitoring: MonitoringService,
    private readonly monitorAdmin: MonitoringAdminService,
    private readonly alertEvents: AlertEventsService,
  ) {}

  /** One step of the monitoring sweep: MONITOR_SWEEP=off stops it with the rest. */
  onModuleInit() { this.monitoring.addSweepStep('auto-remediation', (now) => this.pass(now)); }

  private bad(code: string, message: string): never { throw new BadRequestException({ code, message }); }
  private rule(r: AutoRemediationRule): Rule { return Object.assign(r, { doc: r.document as unknown as RemediationDoc }); }

  // ── Readiness and the customer's switch ───────────────────────────────────

  async readiness() {
    const configured = this.signer.configured();
    const caps = configured ? await this.signer.capabilities().catch(() => null) : null;
    const supports = caps?.status === 200 && (caps.body as { remediations?: number }).remediations === 1;
    return {
      signerConfigured: configured, signerSupportsRemediation: supports,
      sweep: { enabled: process.env.MONITOR_SWEEP !== 'off' },
      why: !configured ? 'Automatic remediation needs the approval signer (APPROVAL_SIGNER_INTERNAL_URL): every remediation is a signed plan.'
        : !supports ? 'The approval signer answering is older than 0.266 and does not support remediation rules. Install the 0.266 signer.' : null,
    };
  }

  private mayManageBusiness(actor: ActorContext, customerId: string) {
    return actor.isPlatformAdmin || (!actor.technician && actor.businessId === customerId && this.acl.isBusinessOwner(actor));
  }

  async enabledFor(customerId: string) {
    const s = await this.prisma.autoRemediationSetting.findUnique({ where: { customerId } });
    return s?.enabled === true;
  }

  /** Turn automatic remediation on or off for one customer. On needs a fresh sign-in; off only narrows. */
  async setEnabled(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const d = SettingDto.safeParse(raw);
    if (!d.success) this.bad('INVALID_REQUEST', d.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const { businessId, enabled } = d.data!;
    await this.acl.assertBusinessInScope(actor, businessId);
    if (!this.mayManageBusiness(actor, businessId)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Business Owner of this customer or a Platform Admin can turn automatic remediation on or off.' });
    if (enabled) assertFresh(freshMethod, { action: 'automation.policy', message: 'Automatic remediation runs approved actions with nobody watching. Confirm it is you.' });
    const biz = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { tenantId: true } });
    const before = await this.enabledFor(businessId);
    await this.prisma.autoRemediationSetting.upsert({
      where: { customerId: businessId }, create: { customerId: businessId, tenantId: biz?.tenantId ?? null, enabled, updatedById: actor.userId }, update: { enabled, updatedById: actor.userId },
    });
    if (before !== enabled) {
      await this.audit.log({ tenantId: biz?.tenantId ?? undefined, customerId: businessId, actorId: actor.userId, actorIp: actor.ip, action: 'AUTO_REMEDIATION_SETTING_CHANGED', resource: 'customer', resourceId: businessId, meta: { enabled, before } });
    }
    return { businessId, enabled };
  }

  // ── Rules: propose, read, switch, revoke ──────────────────────────────────

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null, now = new Date()) {
    const parsed = CreateRuleDto.safeParse(raw);
    if (!parsed.success) this.bad('INVALID_REQUEST', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const dto = parsed.data!;
    const ready = await this.readiness();
    if (!ready.signerConfigured) throw new ServiceUnavailableException({ code: 'APPROVAL_SIGNER_NOT_CONFIGURED', message: ready.why });
    if (!ready.signerSupportsRemediation) throw new ConflictException({ code: 'SIGNER_TOO_OLD', message: ready.why });
    await this.acl.assertBusinessInScope(actor, dto.businessId);
    if (!this.mayManageBusiness(actor, dto.businessId)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Business Owner of this customer or a Platform Admin can make a remediation rule.' });
    const biz = await this.prisma.customer.findUnique({ where: { id: dto.businessId }, select: { name: true, tenantId: true, isActive: true, isArchived: true } });
    if (!biz || !biz.isActive || biz.isArchived) throw new NotFoundException('Business not found');
    if (dto.trigger.monitorKey === null && dto.trigger.kinds.length === 0) this.bad('TRIGGER_EMPTY', 'Name a monitor or at least one alert kind.');

    // The action, closed: a catalog action with fixed parameters, never a command.
    let task: RemediationTask;
    if (dto.task.kind === 'spooler_start') task = { kind: 'spooler_start', params: { service: 'Spooler' } };
    else if (dto.task.kind === 'service') {
      const refusal = serviceRefusal(dto.task.service, dto.task.op);
      if (refusal) this.bad('SERVICE_PROTECTED', refusal.reason);
      task = { kind: 'service', params: { service: dto.task.service, displayName: dto.task.displayName, op: dto.task.op } };
    } else {
      const t = await this.scripts.automationTask(actor, dto.task.scriptVersionId, dto.task.parameters, dto.task.timeoutMinutes, dto.businessId);
      task = { kind: 'script', params: t.params, script: t.block };
    }

    // The scope, as the author sees it now.
    let scope: RemediationDoc['scope'];
    if (dto.scope.kind === 'business') scope = { kind: 'business' };
    else if (dto.scope.kind === 'site') {
      const site = await this.prisma.site.findFirst({ where: { id: dto.scope.siteId, customerId: dto.businessId }, select: { id: true, name: true } });
      if (!site) throw new NotFoundException('Site not found');
      scope = { kind: 'site', siteId: site.id, siteName: site.name.slice(0, 120) };
    } else if (dto.scope.kind === 'group') {
      const g = await this.membership.groupForPolicy(dto.businessId, dto.scope.groupId);
      scope = { kind: 'group', groupId: g.id, groupName: g.name.slice(0, 120) };
    } else {
      if (new Set(dto.scope.endpointIds).size !== dto.scope.endpointIds.length) this.bad('BAD_TARGETS', 'A computer is named twice.');
      const computers = [];
      for (const id of dto.scope.endpointIds) {
        await this.acl.assertEndpointInScope(actor, id);
        const ep = await this.actions.endpointFor(id);
        if (!ep || ep.customerId !== dto.businessId || ep.status === 'ARCHIVED') throw new NotFoundException('Computer not found');
        const name = (ep.hostname ?? ep.name).slice(0, 64);
        if (!ep.rustdeskNode?.rustdeskId || !ep.rustdeskNode.agentSecretHash) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: `${name}: this device has no enrolled device identity.`, endpointId: id });
        computers.push({ endpointId: id, hostname: name, rustdeskId: ep.rustdeskNode.rustdeskId, deviceSecretSha256: identityDigest(ep.rustdeskNode.agentSecretHash, ep.rustdeskNode.enrolmentSecretSha256) });
      }
      scope = { kind: 'computers', computers };
    }

    const signerPolicy = await this.signer.policy(dto.businessId);
    if (signerPolicy.status !== 200) throw new ConflictException({ code: 'APPROVAL_SIGNER_ERROR', message: 'The approval signer did not return this customer\'s policy.' });
    const direct = signerPolicy.body.approval === DIRECT;
    // §58: in direct mode the signer activates it at admission, with no approvers; the request is the decision.
    if (direct) assertFresh(freshMethod, { action: 'actions.direct', message: 'Direct mode: this rule is active as soon as you create it, with no approval step. Confirm it is you.' });
    else assertFresh(freshMethod, { action: 'automation.policy' });

    const user = await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { firstName: true, lastName: true, email: true } });
    const expiresAt = new Date(now.getTime() + dto.expiresInDays * 86_400_000);
    const doc: RemediationDoc = {
      schema: REMEDIATION_SCHEMA, ruleId: randomBytes(16).toString('hex'), name: dto.name, businessId: dto.businessId, businessName: biz.name.slice(0, 120),
      trigger: dto.trigger, scope, workstationsOnly: dto.workstationsOnly, task, limits: dto.limits, verifyMinutes: dto.verifyMinutes,
      createdAt: now.toISOString(), expiresAt: expiresAt.toISOString(),
      createdBy: { userId: actor.userId, name: ([user?.firstName, user?.lastName].filter(Boolean).join(' ') || user?.email || actor.userId).slice(0, 120) },
      reason: dto.reason,
    };
    const shape = RemediationDoc.safeParse(doc);
    if (!shape.success) this.bad('INVALID_REQUEST', shape.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const v = validateRemediationDoc(doc, now);
    if (!v.ok) this.bad(v.reason.toUpperCase(), v.message);
    const digest = remediationDigest(doc);
    const sub = await this.signer.submitRemediation(doc);
    if (sub.status !== 201 || sub.body.digest !== digest || !sub.body.approvalUrl) {
      throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', signerCode: sub.body.error ?? null, message: sub.body.message ?? sub.body.error ?? 'The approval signer refused the rule.' });
    }
    const activeNow = sub.body.direct === true && sub.body.status === 'ACTIVE';
    const row = await this.prisma.autoRemediationRule.create({
      data: {
        id: doc.ruleId, tenantId: biz.tenantId, customerId: dto.businessId, name: dto.name, taskKind: task.kind, monitorKey: dto.trigger.monitorKey,
        document: doc as unknown as Prisma.InputJsonValue, digest, status: activeNow ? 'ACTIVE' : 'AWAITING_APPROVAL', mode: 'dry_run', direct: activeNow,
        approvalUrl: sub.body.approvalUrl, expiresAt, createdById: actor.userId,
      },
    });
    const action = this.actionOf(task);
    await this.audit.log({
      tenantId: biz.tenantId ?? undefined, customerId: dto.businessId, actorId: actor.userId, actorIp: actor.ip, action: 'AUTO_REMEDIATION_RULE_CREATED', resource: 'auto_remediation_rule', resourceId: row.id,
      meta: {
        name: dto.name, digest, approval: activeNow ? 'direct' : 'signed', risk: ruleRisk(doc), action: `${action.id}@${action.version}`, params: task.params,
        trigger: dto.trigger, scope: scope.kind === 'computers' ? { kind: 'computers', endpointIds: scope.computers.map((c) => c.endpointId) } : scope,
        workstationsOnly: dto.workstationsOnly, limits: dto.limits, verifyMinutes: dto.verifyMinutes, expiresAt: doc.expiresAt, mode: 'dry_run', reason: dto.reason,
      },
    });
    return this.detail(actor, row.id, now);
  }

  private actionOf(t: Pick<RemediationTask, 'kind'>): CatalogAction {
    if (t.kind === 'spooler_start') return SERVICE_START;
    if (t.kind === 'service') return SERVICE_CONTROL;
    return SCRIPT_RUN;
  }

  /** A rule this person may read: View devices, in their scope, and every computer it names visible to them. */
  private async scoped(actor: ActorContext, id: string): Promise<Rule> {
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new NotFoundException('Rule not found');
    const r = RuleIdRe.test(id) ? await this.prisma.autoRemediationRule.findUnique({ where: { id } }) : null;
    if (!r) throw new NotFoundException('Rule not found');
    await this.acl.assertBusinessInScope(actor, r.customerId).catch(() => { throw new NotFoundException('Rule not found'); });
    const rule = this.rule(r);
    if (rule.doc.scope?.kind === 'computers') for (const c of rule.doc.scope.computers) await this.acl.assertEndpointInScope(actor, c.endpointId, 'computers:view').catch(() => { throw new NotFoundException('Rule not found'); });
    return rule;
  }

  /** Mirror the signer's view of a rule; keep asking it to revoke until it confirms. */
  private async refresh(r: Rule, now = new Date()): Promise<Rule> {
    if (!this.signer.configured()) return r;
    if (r.status === 'REVOKED') {
      if (r.signerRevokedAt) return r;
      const out = await this.signer.revokeRemediation(r.id, r.revokeReason ?? 'revoked at the portal').catch(() => null);
      if (out?.status !== 200) return r;
      return this.rule(await this.prisma.autoRemediationRule.update({ where: { id: r.id }, data: { signerRevokedAt: new Date(out.body.revokedAt ?? now) } }));
    }
    if (!['AWAITING_APPROVAL', 'ACTIVE'].includes(r.status)) return r;
    const s = await this.signer.remediationStatus(r.id).catch(() => null);
    if (!s || s.status !== 200) {
      if (r.expiresAt <= now) return this.setStatus(r, 'EXPIRED', { reason: 'expired' });
      return r;
    }
    if (s.body.digest !== r.digest) {
      this.logger.error(`remediation rule ${r.id}: the signer holds a different document (digest mismatch); not mirroring its status`);
      return r;
    }
    const st = s.body.status as AutoRemediationRule['status'] | undefined;
    const approvals = (s.body.approvals ?? []) as unknown as Prisma.InputJsonValue;
    if (st === 'REVOKED') {
      const u = await this.prisma.autoRemediationRule.update({ where: { id: r.id }, data: { status: 'REVOKED', revokedAt: new Date(s.body.revokedAt ?? now), revokeReason: r.revokeReason ?? 'revoked on the approval signer', signerRevokedAt: new Date(s.body.revokedAt ?? now), approvals } });
      await this.stopPlans(r.id, 'the remediation rule was revoked on the approval signer');
      await this.audit.log({ tenantId: r.tenantId ?? undefined, customerId: r.customerId, action: 'AUTO_REMEDIATION_RULE_REVOKED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { by: 'approval signer' } });
      return this.rule(u);
    }
    if (st && st !== r.status && ['AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'EXPIRED'].includes(st)) return this.setStatus(r, st, { approvals: s.body.approvals ?? [] }, approvals);
    if (JSON.stringify(r.approvals ?? []) !== JSON.stringify(s.body.approvals ?? [])) return this.rule(await this.prisma.autoRemediationRule.update({ where: { id: r.id }, data: { approvals } }));
    return r;
  }

  private async setStatus(r: Rule, status: AutoRemediationRule['status'], meta: Record<string, unknown>, approvals?: Prisma.InputJsonValue) {
    const u = await this.prisma.autoRemediationRule.update({ where: { id: r.id }, data: { status, ...(approvals !== undefined ? { approvals } : {}), ...(status !== 'ACTIVE' && r.mode === 'live' ? { mode: 'dry_run' } : {}) } });
    await this.audit.log({ tenantId: r.tenantId ?? undefined, customerId: r.customerId, action: 'AUTO_REMEDIATION_RULE_UPDATED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { from: r.status, status, ...meta } });
    return this.rule(u);
  }

  private mayManage(actor: ActorContext, r: AutoRemediationRule) {
    return actor.isPlatformAdmin || r.createdById === actor.userId || this.mayManageBusiness(actor, r.customerId);
  }

  async list(actor: ActorContext, businessId: string | undefined, now = new Date()) {
    if (businessId !== undefined && businessId !== '' && !Id.safeParse(businessId).success) this.bad('INVALID_REQUEST', 'businessId is not an id');
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const scope = this.acl.resolveScope(actor, businessId || null);
    if (scope) await this.acl.assertBusinessInScope(actor, scope);
    const rows = await this.prisma.autoRemediationRule.findMany({ where: scope ? { customerId: scope } : {}, orderBy: { createdAt: 'desc' }, take: 100 });
    const out = [];
    for (const r0 of rows) {
      let r: Rule;
      try { r = await this.scoped(actor, r0.id); } catch { continue; }
      r = await this.refresh(r, now).catch(() => r);
      out.push({ ...this.summary(r), counts: await this.counts(r.id), mayManage: this.mayManage(actor, r) });
    }
    const settings = scope ? await this.prisma.autoRemediationSetting.findUnique({ where: { customerId: scope } }) : null;
    return {
      readiness: await this.readiness(),
      rules: out,
      business: scope ? { id: scope, enabled: settings?.enabled === true, mayManage: this.mayManageBusiness(actor, scope) } : null,
    };
  }

  private summary(r: Rule) {
    const d = r.doc;
    return {
      id: r.id, name: r.name, businessId: r.customerId, businessName: d.businessName, status: r.status, mode: r.mode, direct: r.direct,
      risk: ruleRisk(d), trigger: triggerInWords(d.trigger), task: remediationTaskInWords(d.task), scope: scopeInWords(d.scope, d.businessName, d.workstationsOnly),
      limits: limitsInWords(d.limits, d.verifyMinutes), expiresAt: r.expiresAt, createdAt: r.createdAt, approvalUrl: r.approvalUrl,
    };
  }

  private async counts(ruleId: string) {
    const g = await this.prisma.autoRemediationAttempt.groupBy({ by: ['state'], where: { ruleId }, _count: { _all: true } });
    return Object.fromEntries(g.map((x) => [x.state, x._count._all]));
  }

  async detail(actor: ActorContext, id: string, now = new Date()) {
    let r = await this.scoped(actor, id);
    r = await this.refresh(r, now).catch(() => r);
    const signer = this.signer.configured() ? await this.signer.remediationStatus(r.id).catch(() => null) : null;
    const attempts = await this.prisma.autoRemediationAttempt.findMany({ where: { ruleId: r.id }, orderBy: { updatedAt: 'desc' }, take: 100 });
    const visible = await this.visibleAttempts(actor, attempts);
    return {
      ...this.summary(r), counts: await this.counts(r.id), mayManage: this.mayManage(actor, r),
      document: r.doc, digest: r.digest, approvals: r.approvals ?? [], revokedAt: r.revokedAt, revokeReason: r.revokeReason,
      enabledForBusiness: await this.enabledFor(r.customerId),
      signer: signer?.status === 200 ? { reachable: true, status: signer.body.status ?? null, signedPlans: signer.body.signedPlans ?? 0, refusals: signer.body.refusals ?? [] } : { reachable: false, status: null, signedPlans: null, refusals: [] },
      attempts: visible.shown, attemptsHidden: visible.hidden,
    };
  }

  /** Attempts on computers this reader can see; the rest are counted, never named. */
  private async visibleAttempts(actor: ActorContext, rows: AutoRemediationAttempt[]) {
    const seen = new Map<string, boolean>();
    const shown = [];
    let hidden = 0;
    const names = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: [...new Set(rows.map((a) => a.endpointId))] } }, select: { id: true, name: true, hostname: true } })).map((e) => [e.id, e.hostname ?? e.name]));
    for (const a of rows) {
      if (!seen.has(a.endpointId)) seen.set(a.endpointId, await this.acl.assertEndpointInScope(actor, a.endpointId).then(() => true, () => false));
      if (!seen.get(a.endpointId)) { hidden++; continue; }
      shown.push(this.attemptView(a, names.get(a.endpointId) ?? null));
    }
    return { shown, hidden };
  }

  private attemptView(a: AutoRemediationAttempt, computer: string | null, ruleName?: string) {
    return {
      id: a.id, ruleId: a.ruleId, ...(ruleName !== undefined ? { ruleName } : {}), alertId: a.alertId, endpointId: a.endpointId, computer, attempt: a.attempt, state: a.state, code: a.code, message: a.message,
      jobId: a.jobId, resultAt: a.resultAt, verifyBy: a.verifyBy, finishedAt: a.finishedAt, seen: a.seen, lastSeenAt: a.lastSeenAt, createdAt: a.createdAt,
    };
  }

  /** The attempts on one alert, for the alert's detail: the alert's own visibility (alertWhere), nothing wider. */
  async forAlert(actor: ActorContext, alertId: string) {
    if (!Id.safeParse(alertId).success) throw new NotFoundException('Alert not found');
    const a = await this.prisma.monitorAlert.findFirst({ where: { AND: [{ id: alertId }, this.monitorAdmin.alertWhere(actor)] }, select: { id: true, endpointId: true, endpoint: { select: { name: true, hostname: true } } } });
    if (!a) throw new NotFoundException('Alert not found');
    const rows = await this.prisma.autoRemediationAttempt.findMany({ where: { alertId }, orderBy: [{ createdAt: 'asc' }], take: 50, include: { rule: { select: { name: true } } } });
    const computer = a.endpoint ? (a.endpoint.hostname ?? a.endpoint.name) : null;
    return { attempts: rows.map((x) => this.attemptView(x, computer, x.rule.name)) };
  }

  /** Dry run ↔ live. Live needs the rule ACTIVE on the signer and a fresh sign-in; dry run only narrows. */
  async setMode(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null, now = new Date()) {
    const d = ModeDto.safeParse(raw);
    if (!d.success) this.bad('INVALID_REQUEST', 'mode is dry_run or live');
    let r = await this.scoped(actor, id);
    if (!this.mayManage(actor, r)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only whoever made the rule, a Business Owner of this customer or a Platform Admin can change it.' });
    r = await this.refresh(r, now);
    const mode = d.data!.mode;
    if (mode === 'live') {
      if (r.status !== 'ACTIVE') throw new ConflictException({ code: 'RULE_NOT_ACTIVE', message: `This rule is ${r.status.toLowerCase().replace(/_/g, ' ')} on the approval signer; it can go live only once approved.` });
      assertFresh(freshMethod, { action: 'automation.policy', message: 'Live: this rule runs its action on its own when the alert opens. Confirm it is you.' });
    }
    if (r.mode === mode) return this.detail(actor, id, now);
    await this.prisma.autoRemediationRule.update({ where: { id }, data: { mode } });
    await this.audit.log({ tenantId: r.tenantId ?? undefined, customerId: r.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'AUTO_REMEDIATION_RULE_UPDATED', resource: 'auto_remediation_rule', resourceId: id, meta: { mode, from: r.mode } });
    return this.detail(actor, id, now);
  }

  async revoke(actor: ActorContext, id: string, raw: unknown, now = new Date()) {
    const d = ReasonDto.safeParse(raw);
    if (!d.success) this.bad('INVALID_REQUEST', 'A reason (3 to 300 characters) is required.');
    const r = await this.scoped(actor, id);
    if (!this.mayManage(actor, r)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only whoever made the rule, a Business Owner of this customer or a Platform Admin can revoke it.' });
    const c = await this.prisma.autoRemediationRule.updateMany({ where: { id, status: { not: 'REVOKED' } }, data: { status: 'REVOKED', mode: 'dry_run', revokedAt: now, revokedById: actor.userId, revokeReason: d.data!.reason } });
    if (!c.count) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: 'The rule is already revoked.' });
    const stopped = await this.stopPlans(id, `remediation rule revoked by ${actor.email ?? actor.userId}`);
    const out = this.signer.configured() ? await this.signer.revokeRemediation(id, d.data!.reason).catch(() => null) : null;
    if (out?.status === 200) await this.prisma.autoRemediationRule.update({ where: { id }, data: { signerRevokedAt: new Date(out.body.revokedAt ?? now) } });
    await this.audit.log({ tenantId: r.tenantId ?? undefined, customerId: r.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'AUTO_REMEDIATION_RULE_REVOKED', resource: 'auto_remediation_rule', resourceId: id, meta: { reason: d.data!.reason, signerConfirmed: out?.status === 200, canceledPlans: stopped } });
    return this.detail(actor, id, now);
  }

  /** Cancel what has not reached a computer. Anything delivered runs to its own result. */
  private async stopPlans(ruleId: string, why: string): Promise<number> {
    const ids = (await this.prisma.autoRemediationAttempt.findMany({ where: { ruleId, jobId: { not: null }, state: 'running' }, select: { jobId: true } })).map((x) => x.jobId!);
    let n = 0;
    for (const j of await this.prisma.actionJob.findMany({ where: { id: { in: ids }, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, select: { id: true, status: true, tenantId: true, customerId: true } })) {
      if (j.status === 'AWAITING_APPROVAL') await this.signer.cancel(j.id).catch(() => undefined);
      const c = await this.prisma.actionJob.updateMany({ where: { id: j.id, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, data: { status: 'CANCELED', statusReason: why.slice(0, 200) } });
      if (!c.count) continue;
      n++;
      await this.prisma.actionTarget.updateMany({ where: { jobId: j.id, status: 'PENDING' }, data: { status: 'CANCELED', statusReason: 'plan canceled' } });
      await this.audit.log({ tenantId: j.tenantId ?? undefined, customerId: j.customerId, action: 'ACTION_CANCELED', resource: 'action_job', resourceId: j.id, meta: { reason: why, autoRemediationRuleId: ruleId } });
    }
    return n;
  }

  // ── The sweep step ────────────────────────────────────────────────────────

  /** One pass: mirror the signer, move running attempts on, then act on open alerts. Never throws. */
  async pass(now = new Date()) {
    const rows = await this.prisma.autoRemediationRule.findMany({
      where: { OR: [{ status: { in: ['AWAITING_APPROVAL', 'ACTIVE'] } }, { status: 'REVOKED', signerRevokedAt: null }] }, orderBy: { createdAt: 'asc' }, take: 200,
    });
    const rules: Rule[] = [];
    for (const r0 of rows) {
      try { rules.push(await this.refresh(this.rule(r0), now)); } catch (e) { this.logger.warn(`remediation rule ${r0.id}: ${(e as Error).message}`); rules.push(this.rule(r0)); }
    }
    await this.progress(now);
    const live = rules.filter((r) => ['AWAITING_APPROVAL', 'ACTIVE'].includes(r.status) && r.expiresAt > now);
    if (!live.length) return { rules: 0 };
    const on = new Set((await this.prisma.autoRemediationSetting.findMany({ where: { enabled: true, customerId: { in: [...new Set(live.map((r) => r.customerId))] } }, select: { customerId: true } })).map((s) => s.customerId));
    const acting = live.filter((r) => on.has(r.customerId));
    if (!acting.length) return { rules: 0 };
    const alerts: AlertRow[] = await this.prisma.monitorAlert.findMany({
      where: { state: 'OPEN', endpointId: { not: null }, kind: { not: 'SITE_OUTAGE' }, customerId: { in: [...new Set(acting.map((r) => r.customerId))] } },
      orderBy: { firstSeenAt: 'desc' }, take: PASS_ALERTS,
      select: { id: true, tenantId: true, customerId: true, siteId: true, endpointId: true, ruleKey: true, kind: true, severity: true, state: true, parentId: true, title: true, parent: { select: { state: true } } },
    });
    if (!alerts.length) return { rules: acting.length, alerts: 0 };
    const sups = await this.prisma.monitorSuppression.findMany({ where: { revokedAt: null, endsAt: { gt: now }, startsAt: { lte: now } } });
    const groups = acting.filter((r) => r.doc.scope.kind === 'group').map((r) => (r.doc.scope as { groupId: string }).groupId);
    const members = groups.length ? await this.membership.snapshot(groups) : null;
    let acted = 0;
    for (const r of acting) {
      for (const a of alerts) {
        if (a.customerId !== r.customerId || !triggerMatches(r.doc.trigger, { monitorKey: a.ruleKey, kind: a.kind, severity: a.severity as (typeof SEVERITIES)[number] })) continue;
        try {
          if (await this.consider(r, a, sups, members, now)) acted++;
        } catch (e) { this.logger.warn(`remediation ${r.id} alert ${a.id}: ${(e as Error).message}`); }
      }
    }
    return { rules: acting.length, alerts: alerts.length, acted };
  }

  /** Is the alert's computer inside the rule's scope? Not in scope is not recorded: the rule does not apply. */
  private async inScope(r: Rule, ep: { id: string; customerId: string | null; siteId: string | null; deviceClass: string }, members: Awaited<ReturnType<GroupMembershipService['snapshot']>> | null) {
    const s = r.doc.scope;
    if (ep.customerId !== r.customerId) return false;
    if (r.doc.workstationsOnly && ep.deviceClass !== 'WORKSTATION') return false;
    if (s.kind === 'business') return true;
    if (s.kind === 'site') return ep.siteId === s.siteId;
    if (s.kind === 'group') return !!members && members.members(s.groupId).includes(ep.id);
    if (s.kind === 'computers') return s.computers.some((c) => c.endpointId === ep.id);
    return false;
  }

  /**
   * One rule and one open alert. Returns true when a plan was asked for (or,
   * in a dry run, recorded). Every safety check comes before anything is
   * asked of the signer; each refusal is recorded once per alert, rule and
   * reason, and counted after that.
   */
  private async consider(r: Rule, a: AlertRow, sups: Parameters<typeof suppressionFor>[1], members: Awaited<ReturnType<GroupMembershipService['snapshot']>> | null, now: Date): Promise<boolean> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: a.endpointId! }, select: { id: true, customerId: true, siteId: true, deviceClass: true, status: true, isOnline: true, lastSeenAt: true, hostname: true, name: true } });
    if (!ep || !(await this.inScope(r, ep, members))) return false;
    const L = r.doc.limits;
    const tries = await this.prisma.autoRemediationAttempt.findMany({ where: { ruleId: r.id, alertId: a.id }, orderBy: { createdAt: 'asc' } });
    const runs = tries.filter((t) => t.attempt > 0);
    if (runs.some((t) => OPEN_RUN.includes(t.state))) return false; // waiting for the computer or the monitor
    if (runs.some((t) => t.state === 'cleared')) return false;
    if (tries.some((t) => t.state === 'escalated')) return false;
    if (runs.length >= L.maxAttemptsPerAlert) { await this.escalate(r, a, ep, runs, now); return false; }

    const skip = (code: string, message: string) => this.note(r, a, 'skipped', code, message, now);
    // The computer is leaving: never remediate it.
    if (ep.status !== 'ACTIVE') return skip('offboarding', `${ep.hostname ?? ep.name} is ${ep.status.toLowerCase().replace(/_/g, ' ')}; nothing is run on a computer that is not active.`).then(() => false);
    const removal = await this.prisma.actionJob.findFirst({ where: { endpointId: ep.id, actionId: AGENT_REMOVE.id, status: { in: [...REMOVAL_LIVE] } }, select: { id: true, status: true } });
    if (removal) return skip('offboarding', `${ep.hostname ?? ep.name} is being offboarded (agent removal ${removal.id} is ${removal.status.toLowerCase().replace(/_/g, ' ')}); nothing is run on it.`).then(() => false);
    // A maintenance window covers the alert: people are working on it.
    const sup = suppressionFor({ customerId: a.customerId, siteId: a.siteId, endpointId: a.endpointId, ruleKey: a.ruleKey }, sups, now);
    if (sup) return skip('maintenance', `A maintenance window covers this alert until ${sup.endsAt.toISOString()}; nothing is run during it.`).then(() => false);
    if (await this.containment.blocking('actions', r.customerId)) return skip('contained', 'Containment pauses actions for this customer; nothing is run until it is lifted.').then(() => false);
    const bo = await this.blackouts.activeFor(r.customerId, now);
    if (bo) return skip('blackout', `The blackout "${bo.name}" holds automatic changes for this customer until ${bo.endsAt.toISOString()}.`).then(() => false);
    if (a.parentId && a.parent && a.parent.state !== 'RESOLVED') return skip('grouped_outage', 'The alert is part of a site outage; the computers cannot be reached.').then(() => false);
    if (connectivityOf(ep.isOnline, ep.lastSeenAt, now.getTime()) !== 'online') return skip('offline', `${ep.hostname ?? ep.name} is not online; a remediation is tried only on a computer that can take it now.`).then(() => false);
    // The limits, from the portal's own records (the signer counts from its own ledger as well).
    const recent = await this.prisma.autoRemediationAttempt.findMany({ where: { ruleId: r.id, attempt: { gt: 0 }, createdAt: { gte: new Date(now.getTime() - 86_400_000) } }, select: { endpointId: true, createdAt: true } });
    const mine = recent.filter((x) => x.endpointId === ep.id);
    const last = mine.reduce((m, x) => Math.max(m, x.createdAt.getTime()), 0);
    if (last && now.getTime() - last < L.cooldownMinutes * 60_000) return skip('cooldown', `${ep.hostname ?? ep.name} was remediated under this rule at ${new Date(last).toISOString()}; the rule waits ${L.cooldownMinutes} minute(s) between attempts on one computer.`).then(() => false);
    if (mine.length >= L.maxPerDevicePerDay) return skip('device_rate_limit', `${ep.hostname ?? ep.name} has had ${mine.length} remediation(s) under this rule in 24 hours; the rule allows ${L.maxPerDevicePerDay}.`).then(() => false);
    const hour = recent.filter((x) => now.getTime() - x.createdAt.getTime() < 3_600_000).length;
    if (hour >= L.maxPerHour) return skip('rule_rate_limit', `${hour} remediation(s) ran under this rule in the last hour; it allows ${L.maxPerHour}.`).then(() => false);

    const what = remediationTaskInWords(r.doc.task);
    if (r.mode !== 'live') {
      const fresh = await this.note(r, a, 'dry_run', 'would_run', `Dry run: would ${what.charAt(0).toLowerCase()}${what.slice(1)} on ${ep.hostname ?? ep.name} (attempt ${runs.length + 1} of ${L.maxAttemptsPerAlert}). Nothing was run.`, now);
      if (fresh) await this.audit.log({ tenantId: a.tenantId ?? undefined, customerId: r.customerId, actorId: r.createdById, action: 'AUTO_REMEDIATION_TRIGGERED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { alertId: a.id, endpointId: ep.id, dryRun: true, attempt: runs.length + 1, task: what } });
      return fresh;
    }
    if (r.status !== 'ACTIVE') return skip('rule_not_active', `The rule is ${r.status.toLowerCase().replace(/_/g, ' ')} on the approval signer; nothing runs until it is approved.`).then(() => false);
    const actor = await this.actors.contextFor(r.createdById, r.tenantId ?? '', r.customerId);
    if (!actor) return skip('author_inactive', `${r.doc.createdBy.name}, who made this rule, is no longer active or no longer reaches this customer. Remediations are requested on the author's behalf, so nothing runs. Revoke it and make a new one.`).then(() => false);
    if (r.doc.task.kind === 'script') {
      const p = await this.scripts.automationScriptProblem(r.doc.task.script.allowlistId);
      if (p) return skip('task_revoked', `Nothing runs: ${p}.`).then(() => false);
    }

    const attempt = runs.length + 1;
    const action = this.actionOf(r.doc.task);
    const notAfter = new Date(now.getTime() + REMEDIATION_PLAN_MINUTES * 60_000);
    let job: { id: string };
    try {
      job = await this.actions.createPlan(actor, {
        action, endpointIds: [ep.id], params: r.doc.task.params as unknown as Record<string, unknown>,
        reason: `Automatic remediation "${r.doc.name}" for alert ${a.id} (attempt ${attempt} of ${L.maxAttemptsPerAlert})`.slice(0, 500),
        startsInMinutes: 0, windowHours: 1, window: { notBefore: now, notAfter },
        underPolicy: { policyId: r.id, digest: r.digest, evidence: null, kind: 'remediation', alert: { alertId: a.id, monitorKey: a.ruleKey, kind: a.kind, severity: a.severity } },
        ...(r.doc.task.kind === 'script' ? { script: r.doc.task.script } : {}),
        display: { updates: [], deployment: null, policy: { id: r.id, name: r.doc.name.slice(0, 120), digest: r.digest } },
      });
    } catch (e) {
      const body = e instanceof HttpException ? (e.getResponse() as { code?: string; signerCode?: string | null; message?: string }) : null;
      const code = (body?.signerCode ?? body?.code ?? 'error').toString().slice(0, 64);
      const fresh = await this.note(r, a, 'refused', code, (body?.message ?? (e as Error).message ?? 'The plan was refused.').slice(0, 400), now);
      if (fresh) await this.audit.log({ tenantId: a.tenantId ?? undefined, customerId: r.customerId, actorId: r.createdById, action: 'AUTO_REMEDIATION_SKIPPED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { alertId: a.id, endpointId: ep.id, state: 'refused', code } });
      return false;
    }
    try {
      // 0.292 (§298): the attempt, its timeline row and the alert.updated event it owes are one transaction.
      await this.prisma.$transaction(async (tx) => {
        await tx.autoRemediationAttempt.create({ data: { ruleId: r.id, customerId: r.customerId, endpointId: ep.id, alertId: a.id, attempt, state: 'running', code: 'signed', message: `Signed by the approval signer under this rule: ${what}. Waiting for ${ep.hostname ?? ep.name}.`, jobId: job.id } });
        await tx.monitorAlertEvent.create({ data: { alertId: a.id, type: 'remediation_attempt', detail: { ruleId: r.id, rule: r.doc.name, attempt, jobId: job.id, action: `${action.id}@${action.version}` } } });
        await this.alertEvents.owe(tx, a.id, 'alert.updated');
      });
    } catch (e) {
      // Another sweeper recorded this attempt first; this plan stays as the signer signed it and is canceled before delivery.
      if ((e as { code?: string }).code !== 'P2002') throw e;
      await this.prisma.actionJob.updateMany({ where: { id: job.id, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, data: { status: 'CANCELED', statusReason: 'a second sweeper asked for the same attempt' } });
      return false;
    }
    await this.audit.log({ tenantId: a.tenantId ?? undefined, customerId: r.customerId, actorId: r.createdById, action: 'AUTO_REMEDIATION_TRIGGERED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { alertId: a.id, endpointId: ep.id, dryRun: false, attempt, jobId: job.id, action: `${action.id}@${action.version}`, params: r.doc.task.params } });
    await this.alertEvents.flush(a.id);
    return true;
  }

  /** A note (attempt 0): created once per alert, rule and reason, counted after that. Returns true when it is new. */
  private async note(r: Rule, a: AlertRow, state: 'dry_run' | 'skipped' | 'refused', code: string, message: string, now: Date): Promise<boolean> {
    const prior = await this.prisma.autoRemediationAttempt.findFirst({ where: { ruleId: r.id, alertId: a.id, attempt: 0, code } });
    if (prior) {
      await this.prisma.autoRemediationAttempt.update({ where: { id: prior.id }, data: { seen: { increment: 1 }, lastSeenAt: now, message: message.slice(0, 500), state } });
      return false;
    }
    try {
      await this.prisma.autoRemediationAttempt.create({ data: { ruleId: r.id, customerId: r.customerId, endpointId: a.endpointId!, alertId: a.id, attempt: 0, state, code, message: message.slice(0, 500), lastSeenAt: now } });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') return false;
      throw e;
    }
    if (state === 'skipped') await this.audit.log({ tenantId: a.tenantId ?? undefined, customerId: r.customerId, actorId: r.createdById, action: 'AUTO_REMEDIATION_SKIPPED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { alertId: a.id, endpointId: a.endpointId, state, code } });
    return true;
  }

  /** Attempts exhausted: left for a person. The alert stays open, with the attempts listed on it. */
  private async escalate(r: Rule, a: AlertRow, ep: { id: string; hostname: string | null; name: string }, runs: AutoRemediationAttempt[], now: Date) {
    if (runs.some((t) => OPEN_RUN.includes(t.state) || !FAILED_RUN.includes(t.state))) return;
    const message = `Automatic remediation tried ${runs.length} time(s) on ${ep.hostname ?? ep.name} and did not clear the alert. It is left for a person.`;
    const list = runs.map((t) => ({ attempt: t.attempt, state: t.state, code: t.code, jobId: t.jobId }));
    try {
      // 0.292 (§298): the escalation, its timeline row, the re-check and the alert.updated event it owes are one transaction.
      await this.prisma.$transaction(async (tx) => {
        await tx.autoRemediationAttempt.create({ data: { ruleId: r.id, customerId: r.customerId, endpointId: ep.id, alertId: a.id, attempt: 0, state: 'escalated', code: 'escalated', message, lastSeenAt: now } });
        await tx.monitorAlertEvent.create({ data: { alertId: a.id, type: 'remediation_escalated', detail: { ruleId: r.id, rule: r.doc.name, attempts: list } as unknown as Prisma.InputJsonValue } });
        // Whoever is told about this alert is told now, if they have not been: the notification pass looks at it on this sweep.
        await tx.monitorAlert.updateMany({ where: { id: a.id, state: 'OPEN', notifyFrom: { lte: now } }, data: { nextCheckAt: now } });
        await this.alertEvents.owe(tx, a.id, 'alert.updated');
      });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') return; // already escalated
      throw e;
    }
    await this.audit.log({ tenantId: a.tenantId ?? undefined, customerId: r.customerId, actorId: r.createdById, action: 'AUTO_REMEDIATION_ESCALATED', resource: 'auto_remediation_rule', resourceId: r.id, meta: { alertId: a.id, endpointId: ep.id, attempts: list } });
    await this.alertEvents.flush(a.id);
  }

  /**
   * Running → verifying when the computer reports success (the verification
   * window starts at its result), or failed when it does not. Verifying →
   * cleared when the monitor resolved the alert, or not_cleared when the
   * window passes with the alert still open (or a person closed it: the
   * monitor never confirmed).
   */
  private async progress(now: Date) {
    const open = await this.prisma.autoRemediationAttempt.findMany({
      where: { state: { in: OPEN_RUN } }, take: 500, orderBy: { createdAt: 'asc' },
      include: { rule: { select: { document: true, tenantId: true, createdById: true } }, alert: { select: { state: true, resolvedAt: true, resolvedById: true, tenantId: true } } },
    });
    for (const t of open) {
      try {
        const doc = t.rule.document as unknown as RemediationDoc;
        if (t.state === 'running') {
          const job = t.jobId ? await this.prisma.actionJob.findUnique({ where: { id: t.jobId }, select: { status: true, statusReason: true, targets: { select: { status: true, outcome: true, statusReason: true, resultAt: true } } } }) : null;
          const tg = job?.targets[0];
          if (!job || !tg) { await this.finish(t, 'failed', 'plan_missing', 'The plan is no longer on record.', now); continue; }
          if (tg.status === 'SUCCEEDED') {
            const resultAt = tg.resultAt ?? now;
            await this.prisma.autoRemediationAttempt.updateMany({ where: { id: t.id, state: 'running' }, data: { state: 'verifying', code: 'action_succeeded', message: `The action reported success. Waiting up to ${doc.verifyMinutes} minute(s) for the monitor to clear the alert.`, resultAt, verifyBy: new Date(resultAt.getTime() + doc.verifyMinutes * 60_000) } });
            continue;
          }
          if (TARGET_FAILED.includes(tg.status) || JOB_DEAD.includes(job.status)) {
            const why = tg.outcome ?? tg.statusReason ?? job.statusReason ?? tg.status.toLowerCase();
            await this.finish(t, 'failed', `action_${(TARGET_FAILED.includes(tg.status) ? tg.status : job.status).toLowerCase()}`, `The action did not succeed (${why}). Nothing was verified.`.slice(0, 500), now, tg.resultAt ?? null);
          }
          continue;
        }
        // verifying: 0.280 (§287) the one judgement, shared with ClientSt0r proposals and fixes (monitoring/recovery-verify.ts).
        const out = remediationOutcome(judgeRecovery(t.alert, { resultAt: t.resultAt ?? t.createdAt, verifyBy: t.verifyBy, now }));
        if (out?.code === 'monitor_cleared') {
          await this.finish(t, out.state, out.code, `The monitor cleared the alert at ${t.alert.resolvedAt?.toISOString() ?? now.toISOString()}, after the action.`, now);
        } else if (out?.code === 'resolved_by_person') {
          await this.finish(t, out.state, out.code, 'A person resolved the alert before the monitor confirmed it cleared; remediation did not clear the alert.', now);
        } else if (out?.code === 'still_open') {
          await this.finish(t, out.state, out.code, `Remediation did not clear the alert: the monitor still reported the problem ${doc.verifyMinutes} minute(s) after the action.`, now);
        }
      } catch (e) { this.logger.warn(`remediation attempt ${t.id}: ${(e as Error).message}`); }
    }
  }

  private async finish(t: AutoRemediationAttempt & { rule: { tenantId: string | null; createdById: string } }, state: 'cleared' | 'not_cleared' | 'failed', code: string, message: string, now: Date, resultAt?: Date | null) {
    // 0.292 (§298): the outcome, its timeline row and the alert.updated event it owes are one transaction.
    const c = await this.prisma.$transaction(async (tx) => {
      const n = await tx.autoRemediationAttempt.updateMany({ where: { id: t.id, state: t.state }, data: { state, code, message: message.slice(0, 500), finishedAt: now, ...(resultAt !== undefined && resultAt !== null ? { resultAt } : {}) } });
      if (!n.count) return n;
      await tx.monitorAlertEvent.create({ data: { alertId: t.alertId, type: 'remediation_outcome', detail: { ruleId: t.ruleId, attempt: t.attempt, jobId: t.jobId, outcome: state, code } } });
      await this.alertEvents.owe(tx, t.alertId, 'alert.updated');
      return n;
    });
    if (!c.count) return;
    await this.audit.log({ tenantId: t.rule.tenantId ?? undefined, customerId: t.customerId, actorId: t.rule.createdById, action: 'AUTO_REMEDIATION_OUTCOME', resource: 'auto_remediation_rule', resourceId: t.ruleId, meta: { alertId: t.alertId, endpointId: t.endpointId, attempt: t.attempt, jobId: t.jobId, outcome: state, code } });
    await this.alertEvents.flush(t.alertId);
  }
}
