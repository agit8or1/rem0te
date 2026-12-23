import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { Prisma, type LinuxPackageApproval, type LinuxPackageUpdate, type LinuxUpdateInventory } from '@prisma/client';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RejectionGate } from '../common/rejection-audit';
import { identityDigest } from '../enrollment/enrolment-identity';
import { linuxScanClaimedKey, openLinuxScan } from '../actions/device-result';
import { VulnFeedService } from '../security-center/feeds/vuln-feed.service';
import { VulnAppsService } from '../security-center/vuln-apps.service';
import {
  DecisionInput, LINUX_RULE_TEMPLATES, LinuxApprovalRules, RevokeInput, decideUpdate, deferUntilOk, emergencyActive, inForce, inventoryFromStatement,
  itemRefusal, linuxCompliance, packageFromStatement, packagesFromReadonly, parseLinuxScan, readRules,
  type ApprovalRecord, type ApprovalStatus, type Decision, type InventoryFacts, type LinuxSeverity, type PackageRow,
} from './linux-updates';
import { rebootRequiredSince } from '../linux-overview/linux-overview';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** What the worker posts: its computer, its device secret and the signed envelope. */
const IngestBody = z.object({
  endpointId: z.string().regex(ID_RE),
  agentSecret: z.string().regex(/^[A-Za-z0-9_-]{16,128}$/),
  signed: z.unknown(),
}).strict();
/** The most rows the pending-approvals view reads for one customer. */
export const PENDING_MAX = 1000;

type InvRow = LinuxUpdateInventory;
type PkgRow = LinuxPackageUpdate;
type ApprovalRow = LinuxPackageApproval;
type CveView = { id: string; kev: boolean; match: 'possible' | 'fixed_in_installed'; words: string }[];

const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const isLinux = (platform: string | null | undefined) => (platform ?? '').toLowerCase().startsWith('linux');

export function factsOf(inv: InvRow | null): InventoryFacts | null {
  if (!inv) return null;
  return {
    source: inv.source as InventoryFacts['source'], scannedAt: inv.scannedAt,
    securityCoverage: inv.securityCoverage as InventoryFacts['securityCoverage'], refreshAt: inv.refreshAt, refreshOk: inv.refreshOk,
    rebootRequired: inv.rebootRequired, restartServices: Array.isArray(inv.restartServices) ? inv.restartServices as string[] : null,
    scanOk: inv.scanOk, errors: Array.isArray(inv.errors) ? inv.errors as { code: string; message: string }[] : [],
  };
}

function recordOf(a: ApprovalRow): ApprovalRecord {
  return {
    id: a.id, version: a.version, repo: a.repo, kind: a.kind as ApprovalRecord['kind'], status: a.status as ApprovalStatus,
    requestedById: a.requestedById, decidedById: a.decidedById, decidedAt: a.decidedAt, reason: a.reason, deferUntil: a.deferUntil, expiresAt: a.expiresAt,
  };
}

function forDecision(p: PkgRow) {
  return {
    name: p.name, arch: p.arch, candidate: p.candidate, repo: p.repo, source: p.source as 'worker_signed' | 'readonly_agent',
    security: p.security, severity: p.severity as LinuxSeverity | null, kernel: p.kernel, essential: p.essential, held: p.held, protected: p.protected, firstSeenAt: p.firstSeenAt,
  };
}

/**
 * Linux update inventory, approval rules and package approvals (0.258, §260).
 * The only writer of LinuxUpdateInventory, LinuxPackageUpdate,
 * LinuxApprovalRuleSet and LinuxPackageApproval.
 *
 * The device side: the Linux management worker posts its signed scan
 * statement with its device secret. The secret authenticates the computer;
 * the statement must name that computer's endpoint id and enrolment identity
 * (§210); its signature is checked under the key pinned for that identity.
 * The first verified statement for an identity pins the key it names
 * (trust on first use, bound to the authenticated secret and audited); a
 * statement under any other key is refused until someone who may edit the
 * computer forgets the pin, which empties its inventory. The read-only
 * POSIX agent's UPDATE_SCAN is mapped into the same inventory with security
 * unknown, and never replaces a signed inventory.
 *
 * The console side: computers:view reads a device's inventory and the
 * decision for each update; actions:request on the device requests an
 * approval; approving, denying, deferring, revoking and editing the rules
 * need approver reach over the whole customer: a Business Owner, the MSP,
 * a Business User granted patching:approve, or a technician whose
 * whole-customer assignment grants patching:approve (0.258.1; before it,
 * computers:edit and actions:request); or, when the customer's rules say so,
 * its Business Owners only. An approval answers a request by someone else, never the
 * approver's own. Every change is audited in the transaction that makes it.
 */
@Injectable()
export class LinuxUpdatesService {
  private readonly logger = new Logger('LinuxUpdates');
  private readonly rejections = new RejectionGate();

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    // The KEV ids, only while that feed is on (VulnFeedService.kevIds).
    private readonly feeds: VulnFeedService,
    // 0.258.1 (§140, owner decision 2026-12-21): the device's third-party view, for the
    // distribution's verdict that an installed build already carries a CVE's fix (a backport).
    private readonly vulnApps: VulnAppsService,
  ) {}

  // ── The device ───────────────────────────────────────────────────────────

  private async refused(tenantId: string | null, customerId: string | null, endpointId: string | null, reason: string) {
    const v = this.rejections.admit(RejectionGate.keyOf(endpointId, reason), Date.now());
    if (!v.write) return;
    await this.audit.log({
      action: 'LINUX_SCAN_REFUSED', tenantId: tenantId ?? undefined, customerId: customerId ?? undefined, resource: 'endpoint', resourceId: endpointId ?? undefined,
      meta: { reason, ...(v.suppressed ? { suppressed: v.suppressed } : {}) },
    });
  }

  private secretMatches(stored: string, offered: string): boolean {
    const a = Buffer.from(stored, 'utf8');
    const b = Buffer.from(sha256(offered), 'utf8');
    return a.length === b.length && timingSafeEqual(a, b);
  }

  /** The worker's signed scan. Returns what was stored, or throws with the reason. */
  async ingest(raw: unknown, now = new Date()): Promise<{ accepted: true; stored: boolean; scannedAt: string; updates: number }> {
    const b = IngestBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'BAD_SCAN', message: 'Expected endpointId, agentSecret and signed.' });
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: b.data.endpointId },
      select: { tenantId: true, endpointId: true, agentSecretHash: true, enrolmentSecretSha256: true, endpoint: { select: { customerId: true, tenantId: true, status: true } } },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, b.data.agentSecret)) {
      await this.refused(node?.tenantId ?? null, node?.endpoint?.customerId ?? null, node?.endpointId ?? null, 'unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    const ep = node.endpoint;
    if (!ep?.customerId || ep.status === 'ARCHIVED') throw new NotFoundException('This device is not attached to a customer');
    const endpointId = node.endpointId;
    const identity = identityDigest(node.agentSecretHash, node.enrolmentSecretSha256);
    const tenantId = ep.tenantId ?? node.tenantId ?? null;
    const refuse = async (status: 400 | 409, code: string, message: string) => {
      await this.refused(tenantId, ep.customerId, endpointId, code);
      throw status === 409 ? new ConflictException({ code, message }) : new BadRequestException({ code, message });
    };

    const claimed = linuxScanClaimedKey(b.data.signed);
    if (!claimed) return refuse(400, 'scan_signature_invalid', 'The scan\'s signature is not a device signature.');
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId } });
    const pinned = inv?.source === 'worker_signed' && inv.keyIdentity === identity && inv.resultKey ? inv.resultKey : null;
    if (pinned && claimed !== pinned) return refuse(409, 'scan_key_changed', 'The scan is signed by a key other than the one pinned for this device. Someone who may edit the device must forget the pinned key before a new one is accepted.');
    const opened = openLinuxScan(b.data.signed, pinned ?? claimed);
    if (!opened.ok) return refuse(400, opened.code, opened.message);
    const parsed = parseLinuxScan(opened.bytes, { endpointId, identity }, now);
    if (!parsed.ok) return refuse(400, parsed.code, parsed.message);
    const st = parsed.statement;
    const scannedAt = new Date(st.scannedAt);
    const statementSha256 = sha256(opened.bytes);

    if (inv?.source === 'worker_signed' && pinned) {
      if (inv.scannedAt.getTime() === scannedAt.getTime() && inv.statementSha256 === statementSha256) return { accepted: true, stored: false, scannedAt: st.scannedAt, updates: inv.updateCount };
      if (inv.scannedAt.getTime() >= scannedAt.getTime()) return refuse(409, 'scan_not_newer', 'A newer scan is already stored for this device.');
    }

    const facts = inventoryFromStatement(st);
    const rows = st.updates.map((u) => packageFromStatement(st, u));
    await this.prisma.$transaction(async (tx) => {
      const data = {
        tenantId, customerId: ep.customerId!, source: 'worker_signed', scannedAt, receivedAt: now, statementSha256,
        resultKey: opened.key, keyIdentity: identity, keyPinnedAt: pinned ? inv!.keyPinnedAt : now,
        bootId: st.bootId, uptimeSec: Math.min(st.uptimeSec, 2_147_483_647), os: st.os, arch: st.arch,
        kernelRunning: st.kernel.running, kernelNewest: st.kernel.newestInstalled, virt: st.virt, proxmox: st.proxmox ?? Prisma.DbNull,
        pmKind: st.pm.kind, pmVersion: st.pm.version, pmCaps: st.pm.caps, securityCoverage: facts.securityCoverage,
        refreshAt: facts.refreshAt, refreshOk: facts.refreshOk, refreshErrors: st.refresh.errors, holds: st.holds,
        rebootRequired: st.reboot.required, rebootReason: st.reboot.reason, rebootMechanism: st.reboot.mechanism,
        // 0.277 (§284): when the requirement started, kept while it stays required (linux-overview.ts).
        rebootRequiredSince: rebootRequiredSince(inv, st.reboot.required, scannedAt),
        restartServices: st.restartServices ?? Prisma.DbNull, autoUpdaters: st.autoUpdaters, health: st.health,
        errors: facts.errors, scanOk: facts.scanOk, updateCount: rows.length,
      };
      await tx.linuxUpdateInventory.upsert({ where: { endpointId }, create: { endpointId, ...data }, update: data });
      await this.replacePackages(tx, endpointId, ep.customerId!, 'worker_signed', rows, now);
      if (!pinned) {
        await tx.activityLog.create({
          data: this.audit.entry({
            action: 'LINUX_SCAN_KEY_PINNED', tenantId: tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: endpointId,
            meta: { endpointId, identity, keySha256: sha256(Buffer.from(opened.key, 'base64')).slice(0, 16), previousSource: inv?.source ?? null },
          }),
        });
      }
    });
    return { accepted: true, stored: true, scannedAt: st.scannedAt, updates: rows.length };
  }

  /** Replace one computer's package rows, keeping firstSeenAt for every package whose candidate did not change. */
  private async replacePackages(tx: Prisma.TransactionClient, endpointId: string, customerId: string, source: 'worker_signed' | 'readonly_agent', rows: PackageRow[], now: Date) {
    const old = await tx.linuxPackageUpdate.findMany({ where: { endpointId }, select: { name: true, arch: true, candidate: true, firstSeenAt: true, source: true } });
    const seen = new Map(old.map((o) => [`${o.name}\u0000${o.arch}`, o]));
    await tx.linuxPackageUpdate.deleteMany({ where: { endpointId } });
    if (!rows.length) return;
    await tx.linuxPackageUpdate.createMany({
      data: rows.map((r) => {
        const o = seen.get(`${r.name}\u0000${r.arch}`);
        // The package age the rules count from is the server's own clock: a new candidate (or a new source) starts again.
        const firstSeenAt = o && o.candidate === r.candidate && o.source === source ? o.firstSeenAt : now;
        return {
          endpointId, customerId, name: r.name, arch: r.arch, installed: r.installed, candidate: r.candidate, repo: r.repo, origin: r.origin,
          sizeBytes: r.sizeBytes === null ? null : BigInt(r.sizeBytes), security: r.security, severity: r.severity, cves: r.cves,
          advisories: r.advisories, kernel: r.kernel, essential: r.essential, held: r.held, protected: r.protected, source, firstSeenAt, lastSeenAt: now,
        };
      }),
    });
  }

  /**
   * The read-only agent's UPDATE_SCAN on a Linux computer, mapped into the
   * inventory with security unknown. Never replaces an inventory the worker
   * signed: that one is authoritative, and goes stale on its own. Never throws.
   */
  async recordReadonly(endpointId: string, raw: unknown, ok: boolean, error: string | null, now = new Date()): Promise<void> {
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, customerId: true, tenantId: true } });
      if (!ep?.customerId || !isLinux(ep.platform)) return;
      const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { source: true, rebootRequired: true, rebootRequiredSince: true } });
      if (inv?.source === 'worker_signed') return;
      const mapped = ok ? packagesFromReadonly(raw) : { rows: [], dropped: 0, rebootRequired: null };
      const errors = ok ? (mapped.dropped ? [{ code: 'readonly_titles_dropped', message: `${mapped.dropped} update title(s) were not a package name and version and were left out.` }] : [])
        : [{ code: 'readonly_scan_failed', message: (error ?? 'The read-only agent reported a failure.').slice(0, 500) }];
      await this.prisma.$transaction(async (tx) => {
        const data = {
          tenantId: ep.tenantId, customerId: ep.customerId!, source: 'readonly_agent', scannedAt: now, receivedAt: now,
          statementSha256: null, resultKey: null, keyIdentity: null, keyPinnedAt: null, securityCoverage: null,
          refreshAt: null, refreshOk: null, rebootRequired: mapped.rebootRequired, rebootRequiredSince: rebootRequiredSince(inv, mapped.rebootRequired, now), restartServices: Prisma.DbNull,
          errors, scanOk: ok && mapped.dropped === 0, updateCount: mapped.rows.length,
        };
        await tx.linuxUpdateInventory.upsert({ where: { endpointId }, create: { endpointId, ...data }, update: data });
        // A failed scan keeps the rows of the last one that worked: the inventory says it failed.
        if (ok) await this.replacePackages(tx, endpointId, ep.customerId!, 'readonly_agent', mapped.rows, now);
      });
    } catch (e) {
      this.logger.warn(`read-only Linux inventory for ${endpointId}: ${String(e)}`);
    }
  }

  // ── Who ──────────────────────────────────────────────────────────────────

  private isMsp(a: ActorContext) {
    return a.isPlatformAdmin || (!a.technician && !a.machine && (a.platformPermissions ?? []).includes('technicians:manage' as never));
  }

  /** Why this person may not approve, deny, defer, revoke or edit the rules for this customer, or null. */
  approverRefusal(a: ActorContext, customerId: string, rules: LinuxApprovalRules | null): string | null {
    if (a.machine) return 'An API key does not approve updates or change approval rules.';
    if (rules?.approver === 'business_owner') {
      if (!a.technician && !a.isPlatformAdmin && a.businessId === customerId && this.acl.isBusinessOwner(a)) return null;
      return 'This customer\'s rules say only its Business Owners approve Linux updates and change these rules.';
    }
    if (this.isMsp(a)) return null;
    // 0.258.1 (owner decision 2026-12-21): approving is its own permission, patching:approve.
    if (a.technician) {
      if (a.technician.businessId !== customerId) return 'You are not assigned to this customer.';
      const whole = a.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(CAP.PATCHING_APPROVE));
      return whole ? null : 'Approving needs an assignment that grants Approve Linux updates (patching:approve) over the whole customer.';
    }
    if (a.businessId !== customerId) return 'You do not have access to that customer.';
    if (this.acl.isBusinessOwner(a) || this.acl.can(a, CAP.PATCHING_APPROVE)) return null;
    return 'Linux updates are approved by a Business Owner of this customer, the MSP, or someone granted Approve Linux updates (patching:approve).';
  }

  /** Why this person may not request an approval on this computer, or null. */
  private requestRefusal(a: ActorContext, endpointId: string): string | null {
    if (a.machine) return 'An API key does not request approvals.';
    return this.acl.canOnEndpoint(a, endpointId, [CAP.COMPUTERS_VIEW, CAP.ACTIONS_REQUEST]) ? null : 'Requesting an approval needs actions:request on this device.';
  }

  private async rulesOf(customerId: string): Promise<{ rules: LinuxApprovalRules | null; revision: number | null; updatedAt: Date | null; unreadable: boolean }> {
    const r = await this.prisma.linuxApprovalRuleSet.findUnique({ where: { customerId } });
    if (!r) return { rules: null, revision: null, updatedAt: null, unreadable: false };
    const rules = readRules(r.rules);
    return { rules, revision: r.revision, updatedAt: r.updatedAt, unreadable: !rules };
  }

  // ── Reading ──────────────────────────────────────────────────────────────

  /**
   * CVE context for rows: each CVE a possible match, never confirmed. The
   * scan's advisory names the candidate as the distribution's own fixed
   * version (a backport keeps the upstream version), so the installed build
   * is compared with that, never with an upstream range. KEV is marked only
   * while the KEV feed is on.
   *
   * 0.258.1 (owner decision 2026-12-21, pm.linux-cve-osv-candidates): the
   * distribution feed's verdicts are read through the device's own
   * third-party view (VulnAppsService.forDevice: the caller's scope, and the
   * feed's rules: only while it is on and fresh, only a well-formed "fixed"
   * advisory). A CVE the distribution says is fixed in exactly the installed
   * build is shown as fixed in the installed build, with the advisory. That
   * view failing or saying nothing leaves every CVE possible: it never makes
   * one less possible by default.
   */
  private async cveContext(actor: ActorContext, endpointId: string, rows: PkgRow[]): Promise<(r: PkgRow) => CveView> {
    const any = rows.some((r) => r.cves.length);
    const kev = any ? await this.feeds.views().then((v) => this.feeds.kevIds(v)).catch(() => null) : null;
    const fixed = new Map<string, Map<string, string>>();
    if (any) {
      const view = await this.vulnApps.forDevice(actor, endpointId).catch(() => null);
      for (const m of [...(view?.matches ?? []), ...(view?.withdrawn ?? [])]) {
        if (!m.package || !m.distroFixed?.length) continue;
        const k = `${m.package.name}\u0000${m.package.version}`;
        const byCve = fixed.get(k) ?? new Map<string, string>();
        for (const f of m.distroFixed) byCve.set(f.cve, f.advisory);
        fixed.set(k, byCve);
      }
    }
    return (r: PkgRow) => r.cves.map((c) => {
      const advisory = r.installed ? fixed.get(`${r.name}\u0000${r.installed}`)?.get(c) : undefined;
      if (advisory) {
        return { id: c, kev: !!kev?.has(c), match: 'fixed_in_installed' as const, words: `The distribution's advisory ${advisory} says ${r.installed}, the installed build, already carries this fix.` };
      }
      return { id: c, kev: !!kev?.has(c), match: 'possible' as const,
        words: `Possible: the advisory names ${r.candidate} as the distribution's fixed version${r.installed ? `; ${r.installed} is installed` : ''}.` };
    });
  }

  private view(p: PkgRow, d: Decision, cves: CveView) {
    return {
      name: p.name, arch: p.arch, installed: p.installed, candidate: p.candidate, repo: p.repo, origin: p.origin,
      sizeBytes: p.sizeBytes === null ? null : Number(p.sizeBytes), security: p.security, severity: p.severity,
      cves, advisories: p.advisories, kernel: p.kernel, essential: p.essential, held: p.held, protected: p.protected,
      source: p.source, firstSeenAt: p.firstSeenAt.toISOString(),
      decision: { state: d.state, words: d.words, at: d.at?.toISOString() ?? null, approvalId: d.approvalId, decidable: d.decidable, kernel: d.kernel, supersededVersion: d.supersededVersion },
    };
  }

  /** One device's Linux update inventory, each update's decision and the device's compliance. computers:view. */
  async endpointView(actor: ActorContext, endpointId: string, now = new Date()) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    const ep = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    if (!this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_VIEW])) throw new ForbiddenException({ code: 'NO_CAPABILITY', message: 'You need View devices on this device.' });
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, customerId: true } });
    const linux = isLinux(full?.platform);
    const [inv, pkgs, approvals, rs] = await Promise.all([
      this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id } }),
      this.prisma.linuxPackageUpdate.findMany({ where: { endpointId: ep.id }, orderBy: [{ name: 'asc' }, { arch: 'asc' }] }),
      this.prisma.linuxPackageApproval.findMany({ where: { endpointId: ep.id, status: { in: ['requested', 'approved', 'denied', 'deferred'] } }, orderBy: { createdAt: 'desc' } }),
      full?.customerId ? this.rulesOf(full.customerId) : Promise.resolve({ rules: null, revision: null, updatedAt: null, unreadable: false }),
    ]);
    if (!linux && !inv) return { linux: false, inventory: null, updates: [], compliance: null };
    const cve = await this.cveContext(actor, ep.id, pkgs);
    const recs = new Map<string, ApprovalRecord[]>();
    for (const a of approvals) { const k = `${a.name}\u0000${a.arch}`; recs.set(k, [...(recs.get(k) ?? []), recordOf(a)]); }
    const updates = pkgs.map((p) => this.view(p, decideUpdate(forDecision(p), rs.rules, recs.get(`${p.name}\u0000${p.arch}`) ?? [], now), cve(p)));
    const customerId = full?.customerId ?? '';
    return {
      linux: true,
      inventory: inv ? {
        source: inv.source, scannedAt: inv.scannedAt.toISOString(), receivedAt: inv.receivedAt.toISOString(), os: inv.os, arch: inv.arch,
        kernel: { running: inv.kernelRunning, newestInstalled: inv.kernelNewest }, virt: inv.virt, proxmox: inv.proxmox,
        pm: inv.pmKind ? { kind: inv.pmKind, version: inv.pmVersion, caps: inv.pmCaps } : null, securityCoverage: inv.securityCoverage,
        refresh: { at: inv.refreshAt?.toISOString() ?? null, ok: inv.refreshOk, errors: inv.refreshErrors },
        holds: inv.holds, reboot: { required: inv.rebootRequired, reason: inv.rebootReason, mechanism: inv.rebootMechanism },
        restartServices: inv.restartServices, autoUpdaters: inv.autoUpdaters, health: inv.health, errors: inv.errors, scanOk: inv.scanOk,
        keyPinnedAt: inv.keyPinnedAt?.toISOString() ?? null,
      } : null,
      updates,
      compliance: linuxCompliance(factsOf(inv), pkgs, now),
      rules: { set: !!rs.rules, unreadable: rs.unreadable, emergency: emergencyActive(rs.rules, now) ? rs.rules!.emergency : null, approver: rs.rules?.approver ?? 'approver' },
      may: {
        request: !this.requestRefusal(actor, ep.id),
        approve: customerId ? !this.approverRefusal(actor, customerId, rs.rules) : false,
        forgetKey: inv?.source === 'worker_signed' && this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT]) && !actor.machine,
      },
    };
  }

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived) throw new NotFoundException('Customer not found');
    return b;
  }

  /** The updates of one customer's Linux devices that wait for a person: requested, or needing an approval. computers:view, the devices this person sees. */
  async pending(actor: ActorContext, businessId: unknown, now = new Date()) {
    const b = await this.customer(actor, businessId);
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NO_CAPABILITY', message: 'You need View devices.' });
    const visible = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { customerId: b.id, status: { not: 'ARCHIVED' } }] },
      select: { id: true, name: true, hostname: true }, take: 5000,
    });
    const names = new Map(visible.map((e) => [e.id, e.hostname ?? e.name]));
    const ids = [...names.keys()];
    const rs = await this.rulesOf(b.id);
    const [pkgs, approvals] = ids.length ? await Promise.all([
      this.prisma.linuxPackageUpdate.findMany({ where: { endpointId: { in: ids }, customerId: b.id, source: 'worker_signed' }, orderBy: [{ endpointId: 'asc' }, { name: 'asc' }], take: 20_000 }),
      this.prisma.linuxPackageApproval.findMany({ where: { endpointId: { in: ids }, customerId: b.id, status: { in: ['requested', 'approved', 'denied', 'deferred'] } } }),
    ]) : [[], []];
    const recs = new Map<string, ApprovalRecord[]>();
    for (const a of approvals) { const k = `${a.endpointId}\u0000${a.name}\u0000${a.arch}`; recs.set(k, [...(recs.get(k) ?? []), recordOf(a)]); }
    const reqBy = new Map(approvals.filter((a) => a.status === 'requested').map((a) => [a.id, a]));
    const userIds = [...new Set([...reqBy.values()].map((a) => a.requestedById).filter((x): x is string => !!x))];
    const users = userIds.length ? await this.prisma.user.findMany({ where: { id: { in: userIds } }, select: { id: true, firstName: true, lastName: true, email: true } }) : [];
    const who = new Map(users.map((u) => [u.id, [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email]));
    const out: unknown[] = [];
    let more = false;
    for (const p of pkgs) {
      const d = decideUpdate(forDecision(p), rs.rules, recs.get(`${p.endpointId}\u0000${p.name}\u0000${p.arch}`) ?? [], now);
      if (d.state !== 'needs_approval' && d.state !== 'requested') continue;
      if (out.length >= PENDING_MAX) { more = true; break; }
      const r = d.approvalId ? reqBy.get(d.approvalId) : undefined;
      out.push({
        endpointId: p.endpointId, device: names.get(p.endpointId) ?? '', name: p.name, arch: p.arch, installed: p.installed, candidate: p.candidate, repo: p.repo,
        security: p.security, severity: p.severity, kernel: p.kernel, protected: p.protected, essential: p.essential, cves: p.cves.length,
        state: d.state, words: d.words, supersededVersion: d.supersededVersion,
        request: r ? { id: r.id, by: r.requestedById ? who.get(r.requestedById) ?? 'someone' : null, mine: r.requestedById === actor.userId, at: r.requestedAt?.toISOString() ?? null, reason: r.requestReason } : null,
      });
    }
    return {
      items: out, more, rulesSet: !!rs.rules, unreadableRules: rs.unreadable,
      may: { approve: !this.approverRefusal(actor, b.id, rs.rules), approveWhy: this.approverRefusal(actor, b.id, rs.rules) },
    };
  }

  // ── Rules ────────────────────────────────────────────────────────────────

  /** The rule templates: starting points for the editor, never applied by themselves. */
  templates() {
    return LINUX_RULE_TEMPLATES.map((t) => ({ id: t.id, name: t.name, description: t.description, rules: t.rules }));
  }

  async rulesView(actor: ActorContext, businessId: unknown) {
    const b = await this.customer(actor, businessId);
    const rs = await this.rulesOf(b.id);
    const why = this.approverRefusal(actor, b.id, rs.rules);
    return { businessId: b.id, rules: rs.rules, revision: rs.revision, updatedAt: rs.updatedAt?.toISOString() ?? null, unreadable: rs.unreadable, mayEdit: !why, why, templates: this.templates() };
  }

  /** Set (or with rules null, remove) one customer's rules. Approver reach; audited with before and after in the same transaction. */
  async setRules(actor: ActorContext, raw: unknown, now = new Date()) {
    const body = z.object({ businessId: z.string().regex(ID_RE), rules: z.union([LinuxApprovalRules, z.null()]), revision: z.union([z.number().int().min(1), z.null()]) }).strict().safeParse(raw);
    if (!body.success) throw new BadRequestException({ code: 'BAD_RULES', message: body.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
    const b = await this.customer(actor, body.data.businessId);
    const cur = await this.prisma.linuxApprovalRuleSet.findUnique({ where: { customerId: b.id } });
    const curRules = cur ? readRules(cur.rules) : null;
    const why = this.approverRefusal(actor, b.id, curRules);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    // The new rules must not lock the person saving them out (a switch to Business Owners only, made by someone who is not one).
    if (body.data.rules && this.approverRefusal(actor, b.id, body.data.rules)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Business Owner of this customer may limit approval to its Business Owners.' });
    if ((cur?.revision ?? null) !== body.data.revision) throw new ConflictException({ code: 'RULES_CHANGED', message: 'Someone changed these rules since you opened them. Reload and try again.' });
    const r = body.data.rules;
    if (r?.emergency && Date.parse(r.emergency.until) <= now.getTime()) throw new BadRequestException({ code: 'BAD_RULES', message: 'An emergency policy ends in the future.' });
    if (r?.emergency && Date.parse(r.emergency.until) > now.getTime() + 30 * 86_400_000) throw new BadRequestException({ code: 'BAD_RULES', message: 'An emergency policy lasts at most 30 days.' });
    await this.prisma.$transaction(async (tx) => {
      if (r) {
        if (cur) {
          const u = await tx.linuxApprovalRuleSet.updateMany({ where: { customerId: b.id, revision: cur.revision }, data: { rules: r, revision: cur.revision + 1, updatedById: actor.userId, updatedAt: now } });
          if (!u.count) throw new ConflictException({ code: 'RULES_CHANGED', message: 'Someone changed these rules at the same moment. Reload and try again.' });
        } else {
          await tx.linuxApprovalRuleSet.create({ data: { customerId: b.id, tenantId: b.tenantId, rules: r, revision: 1, updatedById: actor.userId, updatedAt: now, createdAt: now } });
        }
      } else if (cur) {
        const d = await tx.linuxApprovalRuleSet.deleteMany({ where: { customerId: b.id, revision: cur.revision } });
        if (!d.count) throw new ConflictException({ code: 'RULES_CHANGED', message: 'Someone changed these rules at the same moment. Reload and try again.' });
      }
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'LINUX_APPROVAL_RULES_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
          resource: 'linux_approval_rules', resourceId: b.id,
          meta: { before: curRules, after: r, emergencyStarted: !!r?.emergency && !curRules?.emergency, viaTechnicianAssignment: !!actor.technician },
        }),
      });
    }).catch((e) => {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'RULES_CHANGED', message: 'Someone set these rules at the same moment. Reload and try again.' });
      throw e;
    });
    return this.rulesView(actor, b.id);
  }

  // ── Decisions ────────────────────────────────────────────────────────────

  /**
   * Request, approve, deny or defer one or more packages (bulk), each bound to
   * the exact version named. Every item is checked; the ones that may go
   * ahead are written with one audit row each, in one transaction; the rest
   * are returned with why. A device the caller cannot see refuses the whole
   * call (404), so nothing is learnt about another customer's devices.
   */
  async decide(actor: ActorContext, raw: unknown, now = new Date()) {
    const p = DecisionInput.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_DECISION', message: p.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
    const v = p.data;
    if (v.action === 'defer' && !deferUntilOk(v.until!, now)) throw new BadRequestException({ code: 'BAD_DECISION', message: 'A deferral ends in the future, at most 90 days ahead.' });
    const epIds = [...new Set(v.items.map((i) => i.endpointId))];
    const eps = [];
    for (const id of epIds) eps.push(await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW));
    const customers = new Set(eps.map((e) => e.customerId));
    if (customers.size !== 1 || !eps[0].customerId) throw new BadRequestException({ code: 'ONE_CUSTOMER', message: 'One call decides for one customer\'s devices.' });
    const customerId = eps[0].customerId;
    const tenantId = eps[0].tenantId;
    const rs = await this.rulesOf(customerId);
    if (v.action === 'request') {
      for (const e of eps) { const why = this.requestRefusal(actor, e.id); if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why }); }
    } else {
      const why = this.approverRefusal(actor, customerId, rs.rules);
      if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    }
    const [pkgs, approvals] = await Promise.all([
      this.prisma.linuxPackageUpdate.findMany({ where: { endpointId: { in: epIds }, customerId } }),
      this.prisma.linuxPackageApproval.findMany({ where: { endpointId: { in: epIds }, customerId } }),
    ]);
    const pk = new Map(pkgs.map((x) => [`${x.endpointId}\u0000${x.name}\u0000${x.arch}`, x]));
    const results: { endpointId: string; name: string; arch: string; version: string; ok: boolean; code?: string; message?: string }[] = [];
    const writes: { item: typeof v.items[number]; pkg: PkgRow; stale: ApprovalRow[]; record: ApprovalRow | null }[] = [];
    for (const item of v.items) {
      const key = `${item.endpointId}\u0000${item.name}\u0000${item.arch}`;
      const pkg = pk.get(key) ?? null;
      const rows = approvals.filter((a) => a.endpointId === item.endpointId && a.name === item.name && a.arch === item.arch);
      const recs = rows.map(recordOf);
      const record = pkg ? rows.find((a) => inForce(recordOf(a), pkg.candidate, pkg.repo, now)) ?? null : null;
      const cur = pkg ? { candidate: pkg.candidate, decision: decideUpdate(forDecision(pkg), rs.rules, recs, now), record: record ? recordOf(record) : null } : null;
      const no = itemRefusal(v.action, item, cur, { userId: actor.userId, kernelAck: !!v.kernel });
      if (no) { results.push({ ...item, ok: false, ...no }); continue; }
      // Records that are open in the table but no longer in force (an approval past its expiry, a deferral past its date, another version's) are lapsed first.
      const stale = rows.filter((a) => ['approved', 'deferred', 'requested', 'denied'].includes(a.status) && a.version === item.version && a.id !== record?.id);
      writes.push({ item, pkg: pkg!, stale, record });
      results.push({ ...item, ok: true });
    }
    if (!writes.length) return { bulkId: null, results };
    const bulkId = v.items.length > 1 ? randomBytes(8).toString('hex') : null;
    const expiresAt = new Date(now.getTime() + (rs.rules?.approvalValidDays ?? 14) * 86_400_000);
    const ACTION = { request: 'LINUX_UPDATE_APPROVAL_REQUESTED', approve: 'LINUX_UPDATE_APPROVED', deny: 'LINUX_UPDATE_DENIED', defer: 'LINUX_UPDATE_DEFERRED' } as const;
    try {
      await this.prisma.$transaction(async (tx) => {
        for (const w of writes) {
          if (w.stale.length) await tx.linuxPackageApproval.updateMany({ where: { id: { in: w.stale.map((s) => s.id) }, status: { in: ['approved', 'deferred', 'requested', 'denied'] } }, data: { status: 'lapsed', endedAt: now, endReason: 'lapsed' } });
          let id: string;
          const base = { tenantId, customerId, endpointId: w.item.endpointId, name: w.pkg.name, arch: w.pkg.arch, version: w.pkg.candidate, repo: w.pkg.repo, kind: w.pkg.kernel ? 'kernel' : 'package', bulkId };
          if (v.action === 'request') {
            id = (await tx.linuxPackageApproval.create({ data: { ...base, status: 'requested', requestedById: actor.userId, requestedAt: now, requestReason: v.reason } })).id;
          } else if (w.record) {
            // Conditional: the request is still the one this decision answers.
            const data = v.action === 'approve'
              ? { status: 'approved', decidedById: actor.userId, decidedAt: now, reason: v.reason, expiresAt }
              : v.action === 'deny' ? { status: 'denied', decidedById: actor.userId, decidedAt: now, reason: v.reason }
                : { status: 'deferred', decidedById: actor.userId, decidedAt: now, reason: v.reason, deferUntil: new Date(v.until!) };
            const u = await tx.linuxPackageApproval.updateMany({ where: { id: w.record.id, status: 'requested', version: w.pkg.candidate }, data: { ...data, ...(bulkId ? { bulkId } : {}) } });
            if (!u.count) throw new ConflictException({ code: 'DECISION_RACE', message: 'Someone else decided on one of these updates at the same moment. Reload and try again.' });
            id = w.record.id;
          } else {
            // deny / defer with no request (approve always needs one).
            id = (await tx.linuxPackageApproval.create({ data: v.action === 'deny'
              ? { ...base, status: 'denied', decidedById: actor.userId, decidedAt: now, reason: v.reason }
              : { ...base, status: 'deferred', decidedById: actor.userId, decidedAt: now, reason: v.reason, deferUntil: new Date(v.until!) } })).id;
          }
          await tx.activityLog.create({
            data: this.audit.entry({
              action: ACTION[v.action], actorId: actor.userId, actorIp: actor.ip, tenantId: tenantId ?? undefined, customerId,
              resource: 'linux_package_approval', resourceId: id,
              meta: {
                endpointId: w.item.endpointId, package: w.pkg.name, arch: w.pkg.arch, version: w.pkg.candidate, repo: w.pkg.repo, kind: w.pkg.kernel ? 'kernel' : 'package',
                bulkId, reason: v.reason, ...(v.action === 'approve' ? { expiresAt: expiresAt.toISOString(), requestedById: w.record?.requestedById ?? null } : {}),
                ...(v.action === 'defer' ? { until: v.until } : {}), viaTechnicianAssignment: !!actor.technician,
              },
            }),
          });
        }
      });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'DECISION_RACE', message: 'Someone else decided on one of these updates at the same moment. Reload and try again.' });
      throw e;
    }
    return { bulkId, results };
  }

  /** Revoke approvals, denials or deferrals (or withdraw a request). Approver reach over the record's customer; audited each. */
  async revoke(actor: ActorContext, raw: unknown, now = new Date()) {
    const p = RevokeInput.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_REVOKE', message: 'Expected ids (1 to 200) and a reason (3 to 200 characters).' });
    const rows = await this.prisma.linuxPackageApproval.findMany({ where: { id: { in: p.data.ids } } });
    if (rows.length !== new Set(p.data.ids).size) throw new NotFoundException('Approval not found');
    for (const id of new Set(rows.map((r) => r.endpointId))) await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Approval not found'); });
    const customers = new Set(rows.map((r) => r.customerId));
    if (customers.size !== 1) throw new BadRequestException({ code: 'ONE_CUSTOMER', message: 'One call revokes for one customer.' });
    const customerId = rows[0].customerId;
    const rs = await this.rulesOf(customerId);
    const why = this.approverRefusal(actor, customerId, rs.rules);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const open = rows.filter((r) => ['requested', 'approved', 'denied', 'deferred'].includes(r.status));
    if (open.length !== rows.length) throw new ConflictException({ code: 'NOT_OPEN', message: 'One of these is no longer in force.' });
    await this.prisma.$transaction(async (tx) => {
      for (const r of open) {
        const u = await tx.linuxPackageApproval.updateMany({ where: { id: r.id, status: r.status }, data: { status: 'revoked', endedById: actor.userId, endedAt: now, endReason: p.data.reason } });
        if (!u.count) throw new ConflictException({ code: 'DECISION_RACE', message: 'Someone else changed one of these at the same moment. Reload and try again.' });
        await tx.activityLog.create({
          data: this.audit.entry({
            action: 'LINUX_UPDATE_APPROVAL_REVOKED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId,
            resource: 'linux_package_approval', resourceId: r.id,
            meta: { endpointId: r.endpointId, package: r.name, arch: r.arch, version: r.version, was: r.status, reason: p.data.reason, viaTechnicianAssignment: !!actor.technician },
          }),
        });
      }
    });
    return { revoked: open.length };
  }

  /**
   * Forget the worker key pinned for a device: its inventory is removed (it
   * reads as never scanned) and the next verified statement pins the key it
   * names. computers:edit on the device; audited in the same transaction.
   * Approval records stay: each still binds its exact version.
   */
  async forgetKey(actor: ActorContext, endpointId: string) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not change a device\'s trusted key.' });
    const ep = await this.acl.assertEndpointCapabilities(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT]);
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id } });
    if (!inv || inv.source !== 'worker_signed' || !inv.resultKey) throw new ConflictException({ code: 'NO_PINNED_KEY', message: 'No worker key is pinned for this device.' });
    await this.prisma.$transaction(async (tx) => {
      const d = await tx.linuxUpdateInventory.deleteMany({ where: { endpointId: ep.id, resultKey: inv.resultKey } });
      if (!d.count) throw new ConflictException({ code: 'NO_PINNED_KEY', message: 'The pinned key changed at the same moment. Reload and try again.' });
      await tx.linuxPackageUpdate.deleteMany({ where: { endpointId: ep.id } });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'LINUX_SCAN_KEY_FORGOTTEN', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined,
          resource: 'endpoint', resourceId: ep.id,
          meta: { endpointId: ep.id, identity: inv.keyIdentity, keySha256: sha256(Buffer.from(inv.resultKey!, 'base64')).slice(0, 16), pinnedAt: inv.keyPinnedAt?.toISOString() ?? null },
        }),
      });
    });
    return { forgotten: true };
  }
}
