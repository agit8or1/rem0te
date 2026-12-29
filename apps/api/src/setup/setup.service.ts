import { BadRequestException, ConflictException, ForbiddenException, Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PublicUrlService } from '../platform/public-url.service';
import { PlatformSettingsService } from '../platform/platform-settings.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { SignerClient } from '../actions/signer.client';
import { SecurityService } from '../admin/security.service';
import { AdminService } from '../admin/admin.service';
import { RECOMMENDED_KEYS } from '../monitoring/engine';
import { EnrollmentService } from '../enrollment/enrollment.service';
import type { ActorContext } from '../rbac/access-control.service';
import {
  isOptionalStep, setupSteps, setupSummary, OPTIONAL_STEPS, RUSTDESK_SAMPLE,
  type FindingLite, type ServiceState, type SetupFacts,
} from './setup-steps';

const SETUP_FINDINGS = ['portal.approval_signer', 'portal.signed_releases', 'portal.mfa.admins'];
const RELAY_UNITS = { hbbs: 'rustdesk-hbbs', hbbr: 'rustdesk-hbbr' } as const;

async function orNull<T>(p: Promise<T> | (() => T)): Promise<T | null> {
  try { return await (typeof p === 'function' ? p() : p); } catch { return null; }
}

/**
 * Guided setup (0.96, UX P1-10a). Reads only, through the reads the settings
 * pages already make, and judges each step in `setup-steps.ts`. The one write
 * is which optional steps are skipped. Platform Admin only (the controller's
 * guard, and `assert` here again).
 */
@Injectable()
export class SetupService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly urls: PublicUrlService,
    private readonly platform: PlatformSettingsService,
    private readonly trust: UpdateTrustService,
    private readonly signer: SignerClient,
    private readonly security: SecurityService,
    private readonly admin: AdminService,
    private readonly enrollment: EnrollmentService,
  ) {}

  /**
   * Of the most recently seen enrolled RustDesk IDs, how many the ID server's
   * peer table holds, through the enrollment service's one shared, read-only
   * hbbs snapshot (§36): no sqlite3 of its own. null when no answer came back.
   */
  private async rustdeskKnown(): Promise<{ sampled: number; known: number | null }> {
    // 0.256 (§258): only computers with RustDesk (a headless one has no RustDesk ID).
    const nodes = await this.prisma.rustdeskNode.findMany({ where: { rustdeskId: { not: null } }, orderBy: { lastSeenAt: { sort: 'desc', nulls: 'last' } }, take: RUSTDESK_SAMPLE, select: { rustdeskId: true } });
    const answers = await Promise.all(nodes.map((n) => this.enrollment.peerRegisteredWithHbbs(n.rustdeskId!)));
    const decided = answers.filter((a): a is boolean => a !== null);
    return { sampled: nodes.length, known: nodes.length && !decided.length ? null : decided.filter(Boolean).length };
  }

  private assert(actor: ActorContext) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform admin access required');
  }

  async status(actor: ActorContext) {
    this.assert(actor);
    const facts = await this.facts(actor);
    const steps = setupSteps(facts);
    return { steps, summary: setupSummary(steps) };
  }

  private async facts(actor: ActorContext): Promise<SetupFacts> {
    const recommendedKeys = [...RECOMMENDED_KEYS];
    const [tenant, settings, posture, status, devicesWithRustdeskId, admins, customers, technicianAssignments, monitorKeys, smtp, confirmedRecipients, psaAll, psaEnabled, ai] = await Promise.all([
      orNull(this.prisma.tenant.findFirst({ where: actor.tenantId ? { id: actor.tenantId } : { isActive: true }, orderBy: { createdAt: 'asc' }, include: { settings: true, branding: true } })),
      this.platform.get(),
      orNull(this.security.getPosture(false)),
      orNull(this.admin.getStatus(actor)),
      this.prisma.rustdeskNode.count(),
      this.prisma.user.findMany({ where: { isPlatformAdmin: true, status: 'ACTIVE' }, select: { mfaMethods: { where: { isActive: true }, select: { type: true } } } }),
      this.prisma.customer.count({ where: { isArchived: false } }),
      this.prisma.technicianAssignment.count({ where: { revokedAt: null } }),
      this.prisma.monitorRule.findMany({ where: { scopeKey: 'global', enabled: true, key: { in: recommendedKeys } }, select: { key: true }, distinct: ['key'] }),
      this.prisma.smtpSettings.findUnique({ where: { id: 'singleton' }, select: { enabled: true, lastTestResult: true } }),
      this.prisma.emailRecipient.count({ where: { verifiedAt: { not: null } } }),
      this.prisma.psaConnector.count(),
      this.prisma.psaConnector.count({ where: { enabled: true } }),
      this.prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { enabled: true, lastTestResult: true } }),
    ]);

    const lite = (f: { id: string; status: FindingLite['status']; evidence: string; fix?: string; acceptance?: unknown }): FindingLite =>
      ({ id: f.id, status: f.status, evidence: f.evidence, fix: f.fix, accepted: !!f.acceptance });
    const findings = posture ? Object.fromEntries(posture.findings.filter((f) => SETUP_FINDINGS.includes(f.id)).map((f) => [f.id, lite(f)])) : null;
    const tls = posture ? posture.findings.filter((f) => f.id === 'web.tls' || f.id.startsWith('web.tls.')).map(lite) : null;
    const unit = (u: string): ServiceState => (status?.services.find((s) => s.unit === u)?.status ?? 'unknown') as ServiceState;
    const trust = await orNull(() => this.trust.status());
    const rustdeskKnown = (await orNull(this.rustdeskKnown())) ?? { sampled: 0, known: null };
    const address = await orNull(() => this.urls.describe());

    return {
      tenantName: tenant ? tenant.name : null,
      branding: tenant?.branding ? { logo: !!tenant.branding.logoUrl, accentCustom: tenant.branding.accentColor.toUpperCase() !== '#3B82F6' } : null,
      address: address ? { effective: address.effective ?? null, source: address.source } : null,
      tls,
      rustdesk: tenant?.settings ? { relayHost: tenant.settings.rustdeskRelayHost ?? null, publicKey: !!tenant.settings.rustdeskPublicKey } : null,
      relay: status ? { hbbs: unit(RELAY_UNITS.hbbs), hbbr: unit(RELAY_UNITS.hbbr) } : null,
      devicesWithRustdeskId,
      rustdeskKnown,
      relayHostForCheck: tenant?.settings?.rustdeskRelayHost ?? null,
      admins: {
        count: admins.length,
        withMfa: admins.filter((a) => a.mfaMethods.length > 0).length,
        passkeys: admins.reduce((n, a) => n + a.mfaMethods.filter((m) => m.type === 'WEBAUTHN').length, 0),
      },
      findings,
      posture: posture ? { grade: posture.summary.grade, failingCritical: posture.summary.failing.critical, failingHigh: posture.summary.failing.high, unknown: posture.summary.counts.unknown } : null,
      signerConfigured: this.signer.configured(),
      updateTrust: trust ? { configured: trust.configured, reason: trust.reason ?? null, warnings: trust.warnings.length } : null,
      customers,
      technicianAssignments,
      monitoring: { recommended: recommendedKeys.length, present: monitorKeys.length },
      email: smtp ? { enabled: smtp.enabled, lastTest: smtp.lastTestResult ?? null, confirmedRecipients } : { enabled: false, lastTest: null, confirmedRecipients },
      psa: { connectors: psaAll, enabled: psaEnabled },
      ai: ai ? { enabled: ai.enabled, lastTest: ai.lastTestResult ?? null } : { enabled: false, lastTest: null },
      services: status ? status.services.map((s) => ({ name: s.name, status: s.status as ServiceState })) : null,
      skipped: settings.setupSkipped,
    };
  }

  /**
   * Skip an optional step, or bring it back. Hides a prompt and nothing else:
   * no setting changes, so it needs no fresh sign-in. A required step is
   * refused (`STEP_NOT_OPTIONAL`), and so is an unknown one. Audited.
   */
  async setSkipped(actor: ActorContext, step: string, skipped: boolean) {
    this.assert(actor);
    if (!isOptionalStep(step)) throw new BadRequestException({ code: 'STEP_NOT_OPTIONAL', message: 'Only an optional step can be skipped.' });
    await this.platform.get(); // make sure the singleton exists
    const changed = await this.prisma.$transaction(async (tx) => {
      const row = await tx.platformSettings.findUniqueOrThrow({ where: { id: 'singleton' }, select: { setupSkipped: true } });
      const has = row.setupSkipped.includes(step);
      if (has === skipped) return false;
      // Kept in catalog order, so the stored value is canonical.
      const next = OPTIONAL_STEPS.filter((s) => (s === step ? skipped : row.setupSkipped.includes(s)));
      const r = await tx.platformSettings.updateMany({ where: { id: 'singleton', setupSkipped: { equals: row.setupSkipped } }, data: { setupSkipped: next } });
      if (r.count !== 1) throw new ConflictException({ code: 'SETUP_CHANGED', message: 'Someone else changed setup at the same moment. Try again.' });
      return true;
    });
    if (changed) {
      await this.audit.log({
        action: skipped ? 'SETUP_STEP_SKIPPED' : 'SETUP_STEP_RESUMED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
        resource: 'setup', resourceId: step, meta: { step },
      });
    }
    return this.status(actor);
  }
}
