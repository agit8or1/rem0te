import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit, Optional, ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Prisma } from '@prisma/client';
import { createCipheriv, randomBytes } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService, type AgentResult } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { LINUX_RUSTDESK_REINSTALL, LINUX_RUSTDESK_ROTATE, LOCAL_ADMIN_REFUSALS, LOCAL_ADMIN_ROTATE, LOCAL_ADMIN_UNPROVEN, LocalAdminRotateParams, RUSTDESK_ESCROW_ACCOUNT, RustdeskReinstallParams, RustdeskRotateParams } from '../actions/catalog';
import { assertAssigned } from '../common/unassigned';
import { isWindowsPlatform } from '../common/platform';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { openSecret, sealSecret } from '../common/secret-box';
import { ciphertextSha256, escrowAad, EscrowEnvelope, LAPS_ESCROW_KEYS_SCHEMA, newEscrowKey, openEscrow } from './escrow';
import { AccessRevocationEvents, type AccessRevokedEvent } from '../offboarding/access-revocation-events';
import { ATTEMPT_BACKOFF_MS, DEFAULT_POLICY, LocalAdminAgentResult, LocalAdminPolicyDto, lapsFromBaseline, lapsWords, rotationDue, type RotationTrigger, type StoredEscrowRef } from './local-admin';

/**
 * Local administrator passwords (0.268, §271, sec.local-admin-passwords).
 *
 * The one place that holds escrowed local administrator passwords. A
 * rotation is windows.localadmin.rotate@1, a plan like any other, made only
 * by ActionsService.createPlan (access, readiness, containment, the actions
 * pause, one at a time) and signed only by the approval signer after two
 * distinct approvers; never in direct mode. A scheduled rotation is the
 * same request, made in the name of the person who last saved the
 * customer's policy, and waits for the same two approvers.
 *
 * The device draws the password and encrypts it to the escrow key named in
 * the signed plan; this service only ever sees the ciphertext, opens it once
 * to check its commitment, seals it again under ENCRYPTION_KEY and stores
 * it. The plaintext is returned only by reveal(), to a person holding
 * computers:local_admin_reveal, after a reason, MFA when they have it, a
 * fresh confirmation when the confirm policy asks (localadmin.reveal, off by
 * default), the rate limit and an audit row that must be written first. It
 * is never logged, never in an audit row, a result, an export, a report, a
 * webhook, the integration contract or a backup (§271).
 */

const Reason = z.string().trim().min(3).max(500);
const RotateDto = z.object({ reason: Reason, windowHours: z.number().int().min(1).max(24).default(8) }).strict();
const RevealDto = z.object({ reason: Reason }).strict();
/** Reveals one person may make in a day, on top of the per-address rate limit. */
export const REVEALS_PER_DAY = 20;
/** How long the console shows a revealed password before hiding it. */
export const REVEAL_HIDE_SECONDS = 60;

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface RotateAvailability { offered: boolean; possible: boolean; reason: string | null; fix: string | null }

@Injectable()
export class LocalAdminService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('LocalAdmin');
  private readonly encKey: string | undefined;
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    config: ConfigService,
    @Optional() private readonly revocations?: AccessRevocationEvents,
    // 0.315.1 (§325): the signed release's RustDesk version and package digests, for a Linux reinstall.
    @Optional() private readonly updateTrust?: UpdateTrustService,
  ) {
    this.encKey = config.get<string>('ENCRYPTION_KEY');
  }

  onModuleInit() {
    this.actions.onLocalAdminResult((jobId, endpointId, r) => this.recordResult(jobId, endpointId, r));
    // 0.309 (§313): the Linux RustDesk rotation uses the same escrow key.
    this.actions.onLinuxRustdeskRotation((actor, endpointId) => this.requestRustdeskRotation(actor, endpointId));
    this.actions.onRustdeskResult((jobId, endpointId, r) => this.recordRustdeskResult(jobId, endpointId, r));
    this.actions.onLinuxRustdeskReinstall((actor, endpointId) => this.requestRustdeskReinstall(actor, endpointId));
    // 0.302 (sec.local-admin-offboarding-rotation): whoever loses access (offboarding included) leaves a rotation due
    // on every device whose local administrator password they were shown, as §201 stages for RustDesk passwords.
    this.revocations?.on('local-admin', (e) => this.dueAfterRevocation(e));
    if (process.env.LOCAL_ADMIN_SWEEP === 'off') return;
    // A shorter interval only for test stacks.
    const ms = process.env.NODE_ENV === 'test' && Number(process.env.LOCAL_ADMIN_SWEEP_MS) >= 500 ? Number(process.env.LOCAL_ADMIN_SWEEP_MS) : 5 * 60_000;
    this.timer = setInterval(() => { void this.sweep(); }, ms);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── The escrow key ────────────────────────────────────────────────────────

  /**
   * The active key's public half, generated on first use. Two first uses
   * racing both insert; the partial unique index lets one win and the other
   * reads the winner. The private half is sealed before it is stored.
   */
  async activeKey(): Promise<{ kid: string; publicKey: string }> {
    const existing = await this.prisma.localAdminEscrowKey.findFirst({ where: { retiredAt: null }, select: { keyId: true, publicKey: true } });
    if (existing) return { kid: existing.keyId, publicKey: existing.publicKey };
    const k = newEscrowKey();
    let privateKeyEnc: string;
    try {
      privateKeyEnc = sealSecret(this.encKey, 'rem0te-laps-escrow-key-v1', k.privateKey);
    } catch {
      throw new ServiceUnavailableException({ code: 'LOCAL_ADMIN_KEY_UNAVAILABLE', message: 'ENCRYPTION_KEY is not set: no escrow key can be made, so nothing is rotated.' });
    }
    try {
      await this.prisma.localAdminEscrowKey.create({ data: { keyId: k.kid, publicKey: k.publicKey, privateKeyEnc } });
    } catch {
      const winner = await this.prisma.localAdminEscrowKey.findFirst({ where: { retiredAt: null }, select: { keyId: true, publicKey: true } });
      if (!winner) throw new ServiceUnavailableException({ code: 'LOCAL_ADMIN_KEY_UNAVAILABLE', message: 'The escrow key could not be created. Try again.' });
      return { kid: winner.keyId, publicKey: winner.publicKey };
    }
    await this.audit.log({ action: 'LOCAL_ADMIN_ESCROW_KEY_CREATED', resource: 'local_admin_escrow_key', resourceId: k.kid, meta: { keyId: k.kid } });
    this.log.log(`Generated the local administrator escrow key ${k.kid}`);
    return { kid: k.kid, publicKey: k.publicKey };
  }

  /** The key pair for one key id, opened immediately before use. */
  private async keyPair(kid: string): Promise<{ publicKey: string; privateKey: string } | null> {
    const row = await this.prisma.localAdminEscrowKey.findUnique({ where: { keyId: kid }, select: { publicKey: true, privateKeyEnc: true } });
    if (!row) return null;
    try {
      return { publicKey: row.publicKey, privateKey: openSecret(this.encKey, 'rem0te-laps-escrow-key-v1', row.privateKeyEnc) };
    } catch {
      return null;
    }
  }

  /**
   * 0.311 (§271, sec.local-admin-escrow-key-pinned): the escrow public keys
   * that are not retired, as the document the release owner signs into the
   * update chain (the release tooling's escrow key option, target
   * laps/escrow-keys.json). Public keys only; null when none exists yet
   * (reading this never creates one). Platform Admins only.
   */
  private async escrowKeyList(): Promise<{ schema: string; keys: { kid: string; x25519: string }[] } | null> {
    const rows = await this.prisma.localAdminEscrowKey.findMany({ where: { retiredAt: null }, select: { keyId: true, publicKey: true }, orderBy: { createdAt: 'asc' }, take: 8 });
    return rows.length ? { schema: LAPS_ESCROW_KEYS_SCHEMA, keys: rows.map((r) => ({ kid: r.keyId, x25519: r.publicKey })) } : null;
  }

  // ── The customer's policy ─────────────────────────────────────────────────

  private async policyRow(customerId: string) {
    return this.prisma.localAdminPolicy.findUnique({ where: { customerId } });
  }

  private static dto(row: Awaited<ReturnType<LocalAdminService['policyRow']>>): LocalAdminPolicyDto {
    if (!row) return DEFAULT_POLICY;
    return {
      enabled: row.enabled, accountName: row.accountName, createIfMissing: row.createIfMissing, passwordLength: row.passwordLength,
      charset: row.charset as LocalAdminPolicyDto['charset'], rotationDays: row.rotationDays, rotateAfterReveal: row.rotateAfterReveal, revealRotationHours: row.revealRotationHours,
    };
  }

  /** The policy for a customer: what is set (off by default), and whether this person may change it. */
  async policyView(actor: ActorContext, businessId: string) {
    await this.acl.assertBusinessInScope(actor, businessId);
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const row = await this.policyRow(businessId);
    const may = this.acl.isBusinessOwner(actor);
    return {
      policy: LocalAdminService.dto(row), set: !!row, revision: row?.revision ?? 0, updatedAt: row?.updatedAt ?? null,
      may: { edit: may, reason: may ? null : 'Only a Business Owner or a Platform Admin changes this.' },
      unproven: LOCAL_ADMIN_UNPROVEN,
      escrowKeyList: actor.isPlatformAdmin ? await this.escrowKeyList() : null,
    };
  }

  async setPolicy(actor: ActorContext, businessId: string, raw: unknown, freshMethod: string | null) {
    const biz = await this.acl.assertBusinessInScope(actor, businessId);
    this.acl.assertBusinessOwner(actor);
    const p = LocalAdminPolicyDto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    assertFresh(freshMethod, { action: 'localadmin.manage', message: 'Confirm it is you to change local administrator password management for this customer.' });
    const before = await this.policyRow(businessId);
    const row = await this.prisma.localAdminPolicy.upsert({
      where: { customerId: businessId },
      create: { customerId: businessId, tenantId: biz.tenantId, ...p.data, updatedById: actor.userId },
      update: { ...p.data, updatedById: actor.userId, updatedAt: new Date(), revision: { increment: 1 } },
    });
    await this.audit.logOrFail({
      tenantId: biz.tenantId ?? undefined, customerId: businessId, actorId: actor.userId, actorIp: actor.ip,
      action: 'LOCAL_ADMIN_POLICY_CHANGED', resource: 'customer', resourceId: businessId,
      meta: { before: before ? LocalAdminService.dto(before) : null, after: p.data, revision: row.revision },
    });
    return this.policyView(actor, businessId);
  }

  // ── One device ────────────────────────────────────────────────────────────

  private async endpoint(actor: ActorContext, endpointId: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  /** The newest LAPS reading: the device's own report on a rotation, or a security check, whichever is newer. */
  private async lapsReading(endpointId: string) {
    const d = await this.prisma.localAdminDevice.findUnique({ where: { endpointId }, select: { laps: true, lapsAt: true } });
    const p = LocalAdminAgentResult.shape.laps.safeParse(d?.laps);
    const fromRotation = p.success && d?.lapsAt ? { laps: p.data, at: d.lapsAt, source: 'rotation' as const } : null;
    const run = await this.prisma.diagnosticRun.findFirst({
      where: { endpointId, key: 'security_baseline', status: 'COMPLETED', completedAt: { not: null } },
      orderBy: { completedAt: 'desc' }, select: { result: true, completedAt: true },
    });
    const b = run?.completedAt ? lapsFromBaseline(run.result) : null;
    const fromCheck = b && run?.completedAt ? { laps: b, at: run.completedAt, source: 'security_check' as const } : null;
    if (!fromRotation) return fromCheck;
    if (!fromCheck) return fromRotation;
    return fromCheck.at > fromRotation.at ? fromCheck : fromRotation;
  }

  /** Whether this person can ask for a rotation of this device now, and why not. createPlan checks all of it again. */
  async availability(actor: ActorContext, ep: Ep, approval: 'direct' | 'signed' | null, pol: LocalAdminPolicyDto, laps: ReturnType<typeof lapsWords>['state']): Promise<RotateAvailability> {
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true } });
    if (!isWindowsPlatform(full?.platform)) return { offered: false, possible: false, reason: null, fix: null };
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, possible: false, reason: null, fix: null };
    const no = (reason: string, fix: string | null = null): RotateAvailability => ({ offered: true, possible: false, reason, fix });
    if (!pol.enabled) return no('Local administrator password management is off for this customer.', 'A Business Owner turns it on in the customer\'s Local administrator passwords policy.');
    if (!d.ok) return no(d.message);
    if (laps === 'windows_laps' || laps === 'legacy_laps') return no(LOCAL_ADMIN_REFUSALS[laps === 'windows_laps' ? 'windows_laps_configured' : 'legacy_laps_configured'], null);
    const notReady = this.actions.readiness(ep, `${LOCAL_ADMIN_ROTATE.id}@${LOCAL_ADMIN_ROTATE.version}`);
    if (notReady) return no(notReady, /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.268.' : /legacy agent/i.test(notReady) ? 'Switch this device to the signed channel first.' : null);
    if (!full?.isOnline) return no('The device is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    if (approval === 'direct') return no('This customer is in direct mode on the approval signer. A rotation always needs two approvers, so it is not requested in direct mode.', 'Ask the signer\'s operator to put this customer in signed mode.');
    const blocking = await this.actions.blocking(ep.id, LOCAL_ADMIN_ROTATE.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier rotation on this device has an uncertain outcome.' : `A rotation on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Check the device and reconcile it on the Actions tab first.' : 'Wait for it to finish, or cancel it on the Actions tab.');
    return { offered: true, possible: true, reason: null, fix: null };
  }

  /** What the Security tab needs. Nothing is drawn for a device that is not Windows, or where nothing is managed and nothing can be. */
  async overview(actor: ActorContext, endpointId: string, now = new Date()) {
    const ep = await this.endpoint(actor, endpointId);
    const pol = LocalAdminService.dto(await this.policyRow(ep.customerId!));
    const reading = await this.lapsReading(endpointId);
    const words = lapsWords(reading?.laps ?? null);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const avail = await this.availability(actor, ep, approval, pol, words.state);
    const escrows = await this.prisma.localAdminEscrow.findMany({
      where: { endpointId, state: { in: ['current', 'pending'] } }, orderBy: { createdAt: 'desc' }, take: 5,
      select: { id: true, jobId: true, accountName: true, state: true, createdAt: true, confirmedAt: true, revealCount: true, lastRevealedAt: true },
    });
    const current = escrows.find((e) => e.state === 'current') ?? null;
    const pending = escrows.find((e) => e.state === 'pending' && (!current || e.createdAt > current.createdAt)) ?? null;
    const targets = await this.prisma.actionTarget.findMany({
      where: { endpointId, job: { actionId: LOCAL_ADMIN_ROTATE.id } }, orderBy: { createdAt: 'desc' }, take: 10,
      select: { jobId: true, status: true, statusReason: true, outcome: true, result: true, resultAt: true, createdAt: true, reconciledAt: true, job: { select: { status: true, reason: true } } },
    });
    const isWindows = avail.offered || isWindowsPlatform((await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true } }))?.platform);
    if (!isWindows || (!pol.enabled && !current && !pending && targets.length === 0)) {
      return { ...avail, offered: false, managed: false, approval: null, policy: null, laps: null, escrow: null, canReveal: false, jobs: [] };
    }
    const dev = await this.prisma.localAdminDevice.findUnique({ where: { endpointId }, select: { revealRotationDueAt: true, lastAttemptAt: true, lastAttemptCode: true, lastAttemptMessage: true } });
    const canReveal = !!(current || pending) && this.acl.canOnEndpoint(actor, endpointId, [CAP.COMPUTERS_LOCAL_ADMIN_REVEAL]);
    const nextAt = pol.enabled && current?.confirmedAt ? new Date(current.confirmedAt.getTime() + pol.rotationDays * 86_400_000) : null;
    return {
      ...avail, managed: pol.enabled, approval,
      action: { title: LOCAL_ADMIN_ROTATE.title, warnings: LOCAL_ADMIN_ROTATE.warnings, acknowledge: LOCAL_ADMIN_ROTATE.acknowledge, doesNotProve: LOCAL_ADMIN_ROTATE.doesNotProve },
      unproven: LOCAL_ADMIN_UNPROVEN,
      policy: { enabled: pol.enabled, accountName: pol.accountName, createIfMissing: pol.createIfMissing, rotationDays: pol.rotationDays, rotateAfterReveal: pol.rotateAfterReveal, revealRotationHours: pol.revealRotationHours },
      laps: { ...words, readAt: reading?.at ?? null, source: reading?.source ?? null },
      escrow: (current || pending) ? {
        account: (current ?? pending)!.accountName,
        current: current ? { escrowedAt: current.createdAt, confirmedAt: current.confirmedAt, revealCount: current.revealCount, lastRevealedAt: current.lastRevealedAt } : null,
        unconfirmed: pending ? { escrowedAt: pending.createdAt, jobId: pending.jobId } : null,
      } : null,
      canReveal,
      schedule: {
        nextRotationAt: nextAt, revealRotationDueAt: dev?.revealRotationDueAt ?? null,
        due: rotationDue(pol, { confirmedAt: current?.confirmedAt ?? null, revealRotationDueAt: dev?.revealRotationDueAt ?? null }, now),
        lastAttempt: dev?.lastAttemptAt ? { at: dev.lastAttemptAt, code: dev.lastAttemptCode, message: dev.lastAttemptMessage } : null,
      },
      jobs: targets.map((t) => {
        const r = (t.result ?? null) as { reason?: string; detail?: string; localAdmin?: { check?: string; created?: boolean } } | null;
        return {
          jobId: t.jobId, jobStatus: t.job.status, status: t.status, outcome: t.outcome, reason: r?.reason ?? t.statusReason ?? null,
          detail: r?.detail ?? null, explanation: r?.reason ? LOCAL_ADMIN_REFUSALS[r.reason] ?? null : null,
          check: r?.localAdmin?.check ?? null, created: r?.localAdmin?.created === true,
          at: t.resultAt ?? t.createdAt, reconciledAt: t.reconciledAt, requestReason: t.job.reason,
        };
      }),
    };
  }

  /** The signed parameters for this customer's policy and the active escrow key. */
  private async params(pol: LocalAdminPolicyDto): Promise<LocalAdminRotateParams> {
    const k = await this.activeKey();
    return LocalAdminRotateParams.parse({ account: pol.accountName, create: pol.createIfMissing, length: pol.passwordLength, charset: pol.charset, escrowKey: k.publicKey, escrowKid: k.kid });
  }

  /** A person asks for a rotation now: a plan two approvers sign. */
  async requestRotation(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const ep = await this.endpoint(actor, endpointId);
    const p = RotateDto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    assertFresh(freshMethod, { action: 'localadmin.manage', message: 'Confirm it is you to ask for this device\'s local administrator password to be rotated.' });
    const pol = LocalAdminService.dto(await this.policyRow(ep.customerId!));
    const reading = await this.lapsReading(endpointId);
    const st = await this.availability(actor, ep, await this.actions.approvalModeFor(actor, endpointId), pol, lapsWords(reading?.laps ?? null).state);
    if (!st.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Rotating the local administrator password is not available to you on this device: it needs a Windows device and permission to request higher-risk actions on it.' });
    if (!st.possible) throw new ConflictException({ code: 'LOCAL_ADMIN_NOT_POSSIBLE', message: st.reason ?? 'A rotation is not possible on this device now.', fix: st.fix });
    const job = await this.actions.createPlan(actor, {
      action: LOCAL_ADMIN_ROTATE, endpointIds: [endpointId], params: await this.params(pol),
      reason: p.data.reason, startsInMinutes: 0, windowHours: p.data.windowHours, freshMethod,
    });
    await this.attempt(ep, 'requested', `Requested by a person: ${p.data.reason}`.slice(0, 300), job.id);
    await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip, action: 'LOCAL_ADMIN_ROTATION_REQUESTED', resource: 'endpoint', resourceId: endpointId, meta: { jobId: job.id, trigger: 'person', account: pol.accountName } });
    return { job: await this.actions.view(job, actor) };
  }

  private async attempt(ep: { id: string; customerId: string | null; tenantId: string | null }, code: string, message: string, jobId: string | null, now = new Date()) {
    await this.prisma.localAdminDevice.upsert({
      where: { endpointId: ep.id },
      create: { endpointId: ep.id, customerId: ep.customerId!, tenantId: ep.tenantId, lastAttemptAt: now, lastAttemptCode: code, lastAttemptMessage: message.slice(0, 400), lastJobId: jobId, updatedAt: now },
      update: { lastAttemptAt: now, lastAttemptCode: code, lastAttemptMessage: message.slice(0, 400), ...(jobId ? { lastJobId: jobId } : {}), updatedAt: now },
    });
  }

  // ── Reveal ────────────────────────────────────────────────────────────────

  /**
   * Hand the escrowed password to one person, once. Order: scope (a device
   * this person cannot see is a 404), the capability, the reason, MFA when
   * they have it, the fresh confirmation when the policy asks, the daily
   * budget; then the audit row, which must be written or nothing is
   * revealed; then the rotation the policy schedules; only then is the
   * ciphertext opened.
   */
  async reveal(actor: ActorContext, user: { sub: string; mfaVerified?: boolean }, endpointId: string, raw: unknown, freshMethod: string | null, now = new Date()) {
    const ep = await this.endpoint(actor, endpointId);
    if (!this.acl.canOnEndpoint(actor, endpointId, [CAP.COMPUTERS_LOCAL_ADMIN_REVEAL])) {
      await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip, action: 'LOCAL_ADMIN_REVEAL_REFUSED', resource: 'endpoint', resourceId: endpointId, meta: { why: 'capability_missing' } });
      throw new ForbiddenException({ code: 'LOCAL_ADMIN_REVEAL_NOT_GRANTED', message: 'Revealing this device\'s local administrator password needs the Reveal local administrator passwords permission.' });
    }
    if (!(await this.acl.canReachEndpoint(actor, { id: ep.id, customerId: ep.customerId, accessMode: (await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { accessMode: true } }))!.accessMode }, undefined, CAP.COMPUTERS_LOCAL_ADMIN_REVEAL))) {
      throw new ForbiddenException('You have not been given access to this device');
    }
    const b = RevealDto.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A reason of 3 to 500 characters is required: it is recorded with the reveal.' });
    if (user.mfaVerified !== true && (await this.prisma.userMfaMethod.count({ where: { userId: user.sub, type: 'TOTP', isActive: true } })) > 0) {
      throw new ForbiddenException({ code: 'MFA_REQUIRED', message: 'Sign in again with your authenticator to reveal a local administrator password.' });
    }
    assertFresh(freshMethod, { action: 'localadmin.reveal', message: 'Confirm it is you to reveal this device\'s local administrator password.' });
    const today = await this.prisma.activityLog.count({ where: { actorId: actor.userId, action: 'LOCAL_ADMIN_PASSWORD_REVEALED', createdAt: { gt: new Date(now.getTime() - 86_400_000) } } });
    if (today >= REVEALS_PER_DAY) {
      await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip, action: 'LOCAL_ADMIN_REVEAL_REFUSED', resource: 'endpoint', resourceId: endpointId, meta: { why: 'daily_budget', count: today } });
      throw new ForbiddenException({ code: 'LOCAL_ADMIN_REVEAL_BUDGET', message: `You have revealed ${REVEALS_PER_DAY} local administrator passwords in the last 24 hours, the most one person may.` });
    }
    const rows = await this.prisma.localAdminEscrow.findMany({ where: { endpointId, customerId: ep.customerId!, state: { in: ['current', 'pending'] }, sealed: { not: null } }, orderBy: { createdAt: 'desc' }, take: 5 });
    const current = rows.find((r) => r.state === 'current') ?? null;
    const pending = rows.find((r) => r.state === 'pending' && (!current || r.createdAt > current.createdAt)) ?? null;
    if (!current && !pending) throw new NotFoundException({ code: 'NO_ESCROWED_PASSWORD', message: 'Rem0te holds no password for this device\'s managed account. Rotate it first.' });
    const pol = LocalAdminService.dto(await this.policyRow(ep.customerId!));
    const dueAt = pol.enabled && pol.rotateAfterReveal ? new Date(now.getTime() + pol.revealRotationHours * 3_600_000) : null;
    // The record is the control: if it cannot be written, nothing is revealed.
    await this.audit.logOrFail({
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip,
      action: 'LOCAL_ADMIN_PASSWORD_REVEALED', resource: 'endpoint', resourceId: endpointId,
      meta: { account: (current ?? pending)!.accountName, reason: b.data.reason, escrows: [current, pending].filter(Boolean).map((r) => ({ id: r!.id, jobId: r!.jobId, state: r!.state })), rotationDueAt: dueAt?.toISOString() ?? null, fresh: freshMethod ?? null },
    });
    for (const r of [current, pending]) if (r) await this.prisma.localAdminEscrow.update({ where: { id: r.id }, data: { revealCount: { increment: 1 }, lastRevealedAt: now } });
    if (dueAt) {
      const dev = await this.prisma.localAdminDevice.findUnique({ where: { endpointId }, select: { revealRotationDueAt: true } });
      const at = dev?.revealRotationDueAt && dev.revealRotationDueAt < dueAt ? dev.revealRotationDueAt : dueAt;
      await this.prisma.localAdminDevice.upsert({ where: { endpointId }, create: { endpointId, customerId: ep.customerId!, tenantId: ep.tenantId, revealRotationDueAt: at, updatedAt: now }, update: { revealRotationDueAt: at, updatedAt: now } });
    }
    const open = async (r: NonNullable<typeof current>) => {
      try {
        const env = EscrowEnvelope.parse(JSON.parse(openSecret(this.encKey, 'rem0te-laps-escrow-sealed-v1', r.sealed!)));
        const kp = await this.keyPair(env.kid);
        const pw = kp ? openEscrow(env, kp, escrowAad(r.jobId, r.endpointId, r.accountName, env.kid)) : null;
        if (!pw) return null;
        const s = pw.toString('utf8');
        pw.fill(0);
        return s;
      } catch {
        return null;
      }
    };
    const cur = current ? await open(current) : null;
    const unc = pending ? await open(pending) : null;
    if ((current && cur === null) || (pending && unc === null)) {
      await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip, action: 'LOCAL_ADMIN_REVEAL_REFUSED', resource: 'endpoint', resourceId: endpointId, meta: { why: 'escrow_unopenable' } });
      if (cur === null && unc === null) throw new ServiceUnavailableException({ code: 'LOCAL_ADMIN_ESCROW_UNAVAILABLE', message: 'The escrowed password could not be opened (ENCRYPTION_KEY changed?). Nothing was revealed; rotate the password.' });
    }
    return {
      account: (current ?? pending)!.accountName,
      current: current && cur !== null ? { password: cur, escrowedAt: current.createdAt, confirmedAt: current.confirmedAt } : null,
      unconfirmed: pending && unc !== null ? { password: unc, escrowedAt: pending.createdAt, jobId: pending.jobId } : null,
      hideAfterSeconds: REVEAL_HIDE_SECONDS,
      rotationDueAt: dueAt,
    };
  }

  // ── Access lost (0.302, sec.local-admin-offboarding-rotation) ───────────────

  /**
   * A person lost access (AccessRevokedEvent, §201: offboarding, suspension, a narrowed grant…). For every
   * device in the event's scope whose escrowed local administrator password this person was shown
   * (their own LOCAL_ADMIN_PASSWORD_REVEALED rows), whose password has not been confirmed rotated since,
   * and which they can no longer reveal: the reveal's rotation is made due now (revealRotationDueAt), so
   * the schedule asks for it on its next pass exactly as after a reveal: a plan in the name of the
   * policy's author that two approvers sign. Nothing here signs, approves or runs anything, and a
   * customer whose policy is off gets the due date recorded and no request until the policy is on.
   * One audit row per device (LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION), carrying no password.
   */
  async dueAfterRevocation(e: AccessRevokedEvent, now = new Date()) {
    const rows = await this.prisma.activityLog.findMany({
      where: { actorId: e.userId, action: 'LOCAL_ADMIN_PASSWORD_REVEALED', resource: 'endpoint', resourceId: { not: null } },
      select: { resourceId: true, createdAt: true }, orderBy: { createdAt: 'desc' }, take: 5000,
    });
    const last = new Map<string, Date>();
    for (const r of rows) if (!last.has(r.resourceId!)) last.set(r.resourceId!, r.createdAt);
    const ids = [...last.keys()].filter((id) => !e.endpointIds?.length || e.endpointIds.includes(id));
    if (!ids.length) return [];
    const eps = await this.prisma.endpoint.findMany({
      where: { id: { in: ids }, customerId: e.customerId ? e.customerId : { not: null } },
      select: { id: true, customerId: true, tenantId: true, accessMode: true }, take: 500,
    });
    const out: { endpointId: string; outcome: 'due' | 'rotated_since' | 'still_has_access'; revealedAt: string }[] = [];
    for (const ep of eps) {
      const at = last.get(ep.id)!;
      const base = { endpointId: ep.id, revealedAt: at.toISOString() };
      const current = await this.prisma.localAdminEscrow.findFirst({ where: { endpointId: ep.id, state: 'current' }, select: { confirmedAt: true } });
      if (current?.confirmedAt && current.confirmedAt > at) { out.push({ ...base, outcome: 'rotated_since' }); continue; }
      const actor = ep.tenantId ? await this.actors.contextFor(e.userId, ep.tenantId, ep.customerId) : null;
      if (actor && this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_LOCAL_ADMIN_REVEAL]) && (await this.acl.canReachEndpoint(actor, ep, undefined, CAP.COMPUTERS_LOCAL_ADMIN_REVEAL))) {
        out.push({ ...base, outcome: 'still_has_access' });
        continue;
      }
      const dev = await this.prisma.localAdminDevice.findUnique({ where: { endpointId: ep.id }, select: { revealRotationDueAt: true } });
      const due = dev?.revealRotationDueAt && dev.revealRotationDueAt < now ? dev.revealRotationDueAt : now;
      await this.prisma.localAdminDevice.upsert({
        where: { endpointId: ep.id },
        create: { endpointId: ep.id, customerId: ep.customerId!, tenantId: ep.tenantId, revealRotationDueAt: due, updatedAt: now },
        update: { revealRotationDueAt: due, updatedAt: now },
      });
      const pol = await this.prisma.localAdminPolicy.findUnique({ where: { customerId: ep.customerId! }, select: { enabled: true } });
      await this.audit.log({
        tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: e.actorId ?? undefined, actorIp: e.actorIp,
        action: 'LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION', resource: 'endpoint', resourceId: ep.id,
        meta: { subjectUserId: e.userId, trigger: e.trigger, revealedAt: at.toISOString(), dueAt: due.toISOString(), policyEnabled: pol?.enabled === true },
      });
      out.push({ ...base, outcome: 'due' });
    }
    if (out.some((o) => o.outcome === 'due')) this.log.log(`${e.trigger}: a local administrator rotation is due on ${out.filter((o) => o.outcome === 'due').length} device(s)`);
    return out;
  }

  // ── A result from the device ──────────────────────────────────────────────

  /**
   * Called by ActionsService.recordResults for windows.localadmin.rotate,
   * before the result is recorded. Records the LAPS reading; checks the
   * escrow (its key, its binding to this job, device and account, and its
   * commitment) and stores it sealed: current when the device's logon check
   * accepted it (the previous ones are then erased), pending otherwise (the
   * previous current stays). Throws only when it could not store: the result
   * is then neither recorded nor acknowledged.
   */
  async recordResult(jobId: string, endpointId: string, r: AgentResult): Promise<StoredEscrowRef | null> {
    const la = r.localAdmin;
    if (!la) return null;
    const job = await this.prisma.actionJob.findUnique({ where: { id: jobId }, select: { customerId: true, tenantId: true, params: true, actionId: true } });
    if (!job || job.actionId !== LOCAL_ADMIN_ROTATE.id) return null;
    const now = new Date();
    if (la.laps.windowsLaps !== 'unknown' || la.laps.legacyLaps !== 'unknown' || !la.escrow) {
      await this.prisma.localAdminDevice.upsert({
        where: { endpointId },
        create: { endpointId, customerId: job.customerId, tenantId: job.tenantId, laps: la.laps as unknown as Prisma.InputJsonValue, lapsAt: now, updatedAt: now },
        update: { laps: la.laps as unknown as Prisma.InputJsonValue, lapsAt: now, updatedAt: now },
      });
    }
    if (!la.escrow) return null;
    const e = la.escrow;
    const ref = { kid: e.kid, ciphertextSha256: ciphertextSha256(e), commitment: e.commitment };
    const reject = async (why: string): Promise<StoredEscrowRef> => {
      await this.audit.log({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, action: 'LOCAL_ADMIN_ESCROW_REJECTED', resource: 'action_job', resourceId: jobId, meta: { endpointId, why, ...ref } });
      return { ...ref, stored: 'rejected' };
    };
    const params = LocalAdminRotateParams.safeParse(job.params);
    if (!params.success || params.data.account !== la.account || params.data.escrowKid !== e.kid) return reject('not_the_signed_parameters');
    const kp = await this.keyPair(e.kid);
    if (!kp) return reject('unknown_key');
    const pw = openEscrow(e, kp, escrowAad(jobId, endpointId, la.account, e.kid));
    if (!pw) return reject('does_not_open');
    pw.fill(0);
    const confirmed = r.outcome === 'succeeded' && (la.check === 'verified' || la.check === 'restricted');
    const sealed = sealSecret(this.encKey, 'rem0te-laps-escrow-sealed-v1', JSON.stringify(e));
    try {
      await this.prisma.$transaction(async (tx) => {
        if (confirmed) {
          // The previous passwords are no longer the account's: erased, not kept.
          await tx.localAdminEscrow.updateMany({ where: { endpointId, state: { in: ['current', 'pending'] }, createdAt: { lte: now } }, data: { state: 'superseded', sealed: null, erasedAt: now } });
        }
        await tx.localAdminEscrow.create({ data: {
          tenantId: job.tenantId, customerId: job.customerId, endpointId, jobId, accountName: la.account, keyId: e.kid, sealed,
          ciphertextSha256: ref.ciphertextSha256, commitment: ref.commitment, state: confirmed ? 'current' : 'pending', confirmedAt: confirmed ? now : null,
        } });
        if (confirmed) {
          await tx.localAdminDevice.upsert({ where: { endpointId }, create: { endpointId, customerId: job.customerId, tenantId: job.tenantId, revealRotationDueAt: null, updatedAt: now }, update: { revealRotationDueAt: null, updatedAt: now } });
        }
        await tx.activityLog.create({ data: this.audit.entry({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, action: 'LOCAL_ADMIN_ESCROWED', resource: 'action_job', resourceId: jobId, meta: { endpointId, account: la.account, state: confirmed ? 'current' : 'pending', outcome: r.outcome, check: la.check ?? null, created: la.created, ...ref } }) });
      });
    } catch (err) {
      // Already stored (a re-delivery): the same reference.
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002' && (await this.prisma.localAdminEscrow.count({ where: { jobId } })) > 0) return { ...ref, stored: 'escrowed' };
      throw err;
    }
    return { ...ref, stored: 'escrowed' };
  }

  // ── RustDesk password rotation on Linux (0.309, §313) ─────────────────────
  // Changed in 0.309 at the owner's decision of 2026-12-28 (ra.credentials
  // linux). A console rotation of a Linux computer whose management worker
  // has checked in is linux.rustdesk.rotate@1, a plan like any other
  // (createPlan: scope, readiness, the customer's approval policy, the
  // signer), whose only parameters are this escrow key. The worker draws the
  // password and reports only the ciphertext; it is opened here once, checked
  // against its commitment and its binding to the job, the device and the
  // fixed label, and stored as the computer's permanent password under
  // ENCRYPTION_KEY in EndpointsService's format, so Connect and the audited
  // reveal read it as any other. Never logged, audited, kept in a result or
  // sent to the browser by this path.

  /** The console's Rotate credential on a Linux computer with a worker: a plan for its approvers. */
  async requestRustdeskRotation(actor: ActorContext, endpointId: string) {
    const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { rustdeskId: true } });
    if (!node?.rustdeskId) throw new BadRequestException({ code: 'NO_RUSTDESK', message: 'This computer is enrolled headless: it has no RustDesk password to rotate.' });
    const k = await this.activeKey();
    const job = await this.actions.createPlan(actor, {
      action: LINUX_RUSTDESK_ROTATE, endpointIds: [endpointId], params: RustdeskRotateParams.parse({ escrowKey: k.publicKey, escrowKid: k.kid }),
      reason: 'RustDesk password rotation requested from the console', startsInMinutes: 0, windowHours: 8,
    });
    return { success: true, status: 'PENDING_APPROVAL', jobId: job.id };
  }

  /**
   * 0.315.1 (ra.linux-reinstall, §325; changed in 0.315.1 at the owner's
   * decision of 2026-12-28): Reinstall RustDesk on a Linux computer whose
   * worker reports it. A linux.rustdesk.reinstall@1 plan, never direct (two
   * approvers), naming the version and package digests the published signed
   * release's posix/rustdesk.txt says (never a URL), and this escrow key. The
   * worker checks the release again itself; the password is stored only by
   * recordRustdeskResult, once the device confirms it.
   */
  async requestRustdeskReinstall(actor: ActorContext, endpointId: string) {
    const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { rustdeskId: true } });
    if (!node?.rustdeskId) throw new BadRequestException({ code: 'NO_RUSTDESK', message: 'This computer is enrolled headless: it has no RustDesk to reinstall.' });
    const rel = this.updateTrust?.signedRustdeskRelease() ?? null;
    if (!rel) throw new ConflictException({ code: 'RUSTDESK_RELEASE_NOT_SIGNED', message: 'This server has not published a signed release naming the RustDesk version and its Linux package digests (posix/rustdesk.txt), so nothing can be reinstalled from it. Publish a release first.' });
    const k = await this.activeKey();
    const job = await this.actions.createPlan(actor, {
      action: LINUX_RUSTDESK_REINSTALL, endpointIds: [endpointId],
      params: RustdeskReinstallParams.parse({ version: rel.version, sha256: { x86_64: rel.linux.x86_64, aarch64: rel.linux.aarch64 }, escrowKey: k.publicKey, escrowKid: k.kid }),
      reason: `Reinstall RustDesk ${rel.version} from the signed release, requested from the console`, startsInMinutes: 0, windowHours: 8,
    });
    return { success: true, status: 'PENDING_APPROVAL', jobId: job.id };
  }

  /** EndpointsService.encryptPassword's format: iv:tag:ciphertext, hex, AES-256-GCM under ENCRYPTION_KEY. */
  private sealCredential(text: string): string {
    if (!this.encKey || !/^[0-9a-fA-F]{64}$/.test(this.encKey)) throw new Error('ENCRYPTION_KEY is not set');
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', Buffer.from(this.encKey, 'hex'), iv);
    const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
    return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
  }

  /**
   * A linux.rustdesk.rotate result. Stored only when the worker set the
   * password, the ciphertext opens under the signed key id with this job's,
   * device's and label's associated data, and its commitment holds; otherwise
   * the stored password stays and ENDPOINT_CREDENTIAL_ROTATION_FAILED says
   * why. Throws only when it could not store (nothing is then acknowledged).
   */
  async recordRustdeskResult(jobId: string, endpointId: string, r: AgentResult): Promise<{ kid: string; ciphertextSha256: string; commitment: string; stored: 'stored' | 'rejected' | 'not_set' } | null> {
    const e = r.rustdesk?.escrow;
    if (!e) return null;
    const job = await this.prisma.actionJob.findUnique({ where: { id: jobId }, select: { tenantId: true, customerId: true, params: true, actionId: true } });
    // 0.315.1 (§325): a reinstall's new password is stored the same way.
    if (!job || (job.actionId !== LINUX_RUSTDESK_ROTATE.id && job.actionId !== LINUX_RUSTDESK_REINSTALL.id)) return null;
    const ref = { kid: e.kid, ciphertextSha256: ciphertextSha256(e), commitment: e.commitment };
    const fail = async (reason: string, stored: 'rejected' | 'not_set') => {
      await this.audit.log({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED', resource: 'endpoint', resourceId: endpointId, meta: { reason, jobId, source: 'linux_worker', ...ref } });
      return { ...ref, stored };
    };
    const params = job.actionId === LINUX_RUSTDESK_REINSTALL.id ? RustdeskReinstallParams.safeParse(job.params) : RustdeskRotateParams.safeParse(job.params);
    if (!params.success || params.data.escrowKid !== e.kid) return fail('not_the_signed_parameters', 'rejected');
    const kp = await this.keyPair(e.kid);
    if (!kp) return fail('unknown_key', 'rejected');
    const pw = openEscrow(e, kp, escrowAad(jobId, endpointId, RUSTDESK_ESCROW_ACCOUNT, e.kid));
    if (!pw) return fail('does_not_open', 'rejected');
    try {
      // Not confirmed by RustDesk: the password may or may not be in use, so the stored one stays.
      if (r.outcome !== 'succeeded' || !r.rustdesk?.set) return await fail(r.reason === 'interrupted' ? 'interrupted' : 'set_failed', 'not_set');
      const sealed = this.sealCredential(pw.toString('utf8'));
      const now = new Date();
      await this.prisma.$transaction(async (tx) => {
        const w = await tx.rustdeskNode.updateMany({ where: { endpointId }, data: { permanentPassword: sealed, pendingPassword: null, pendingPasswordAt: null, rotationAckAt: now } });
        if (w.count !== 1) throw new Error('no RustDesk node for this computer');
        await tx.activityLog.create({ data: this.audit.entry({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, action: 'ENDPOINT_CREDENTIAL_ROTATED', resource: 'endpoint', resourceId: endpointId, meta: { jobId, source: 'linux_worker', ...(r.rustdesk?.installed ? { reinstalled: r.rustdesk.installed } : {}), ...ref } }) });
      });
      return { ...ref, stored: 'stored' };
    } finally {
      pw.fill(0);
    }
  }

  // ── The schedule ──────────────────────────────────────────────────────────

  /**
   * Every five minutes: for each customer whose policy is on, each Windows
   * device with a confirmed escrow due a rotation (its interval passed, or a
   * reveal's rotation is due) is asked for one, in the name of the person who
   * last saved the policy. The plan waits for two approvers like any other;
   * nothing here signs, approves or runs anything. At most one request per
   * device every six hours, none while one is open, none where the device
   * reported Windows LAPS.
   */
  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      const policies = await this.prisma.localAdminPolicy.findMany({ where: { enabled: true }, take: 500 });
      for (const p of policies) {
        try { await this.sweepCustomer(p, now); } catch (e) { this.log.warn(`sweep ${p.customerId}: ${(e as Error).message}`); }
      }
    } finally { this.busy = false; }
  }

  private async sweepCustomer(p: NonNullable<Awaited<ReturnType<LocalAdminService['policyRow']>>>, now: Date) {
    const pol = LocalAdminService.dto(p);
    const currents = await this.prisma.localAdminEscrow.findMany({ where: { customerId: p.customerId, state: 'current' }, select: { endpointId: true, confirmedAt: true } });
    const due = await this.prisma.localAdminDevice.findMany({ where: { customerId: p.customerId, revealRotationDueAt: { lte: now } }, select: { endpointId: true } });
    const ids = [...new Set([...currents.map((c) => c.endpointId), ...due.map((d) => d.endpointId)])];
    let actor: ActorContext | null | undefined;
    for (const endpointId of ids.slice(0, 200)) {
      const dev = await this.prisma.localAdminDevice.findUnique({ where: { endpointId } });
      const trigger = rotationDue(pol, { confirmedAt: currents.find((c) => c.endpointId === endpointId)?.confirmedAt ?? null, revealRotationDueAt: dev?.revealRotationDueAt ?? null }, now);
      if (!trigger) continue;
      if (dev?.lastAttemptAt && now.getTime() - dev.lastAttemptAt.getTime() < ATTEMPT_BACKOFF_MS) continue;
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, tenantId: true, platform: true } });
      if (!ep || ep.customerId !== p.customerId || !isWindowsPlatform(ep.platform)) continue;
      if (await this.actions.blocking(endpointId, LOCAL_ADMIN_ROTATE.id)) continue;
      const reading = await this.lapsReading(endpointId);
      if (['windows_laps', 'legacy_laps'].includes(lapsWords(reading?.laps ?? null).state)) continue;
      if (actor === undefined) actor = await this.actors.contextFor(p.updatedById, p.tenantId ?? '', p.customerId);
      await this.requestScheduled(actor, ep, pol, trigger, now);
    }
  }

  private async requestScheduled(actor: ActorContext | null, ep: { id: string; customerId: string | null; tenantId: string | null }, pol: LocalAdminPolicyDto, trigger: RotationTrigger, now: Date) {
    const fail = async (code: string, message: string) => {
      await this.attempt(ep, code, message, null, now);
      await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, action: 'LOCAL_ADMIN_ROTATION_NOT_REQUESTED', resource: 'endpoint', resourceId: ep.id, meta: { trigger, code, message: message.slice(0, 300) } });
    };
    if (!actor) return fail('requester_no_longer_authorized', 'The person who last saved this customer\'s policy no longer has access to it; a Business Owner saves the policy again to take over the schedule.');
    try {
      const reason = trigger === 'after_reveal'
        ? 'Scheduled rotation after the local administrator password was revealed (customer policy).'
        : `Scheduled rotation: the password is older than ${pol.rotationDays} days (customer policy).`;
      const job = await this.actions.createPlan(actor, {
        action: LOCAL_ADMIN_ROTATE, endpointIds: [ep.id], params: await this.params(pol), reason, startsInMinutes: 0, windowHours: 24,
      });
      await this.attempt(ep, 'requested', reason, job.id, now);
      await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: actor.userId, action: 'LOCAL_ADMIN_ROTATION_REQUESTED', resource: 'endpoint', resourceId: ep.id, meta: { jobId: job.id, trigger, account: pol.accountName } });
    } catch (e) {
      const b = (e as { getResponse?: () => { code?: string; signerCode?: string | null; message?: string } }).getResponse?.();
      await fail((b?.signerCode ?? b?.code ?? 'request_failed').slice(0, 64), (b?.message ?? (e as Error).message).slice(0, 400));
    }
  }
}
