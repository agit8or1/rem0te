import type { LinuxScheduleBinding } from '../actions/linux-schedule-doc';
import { BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException, type OnModuleInit } from '@nestjs/common';
import { Prisma, type ActionJob, type ActionTarget, type LinuxPackageTxn } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { ActionsService, type AgentResult } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { identityDigest } from '../enrollment/enrolment-identity';
import {
  LINUX_PACKAGES_DOWNLOAD, LINUX_PACKAGES_INSTALL, LINUX_PACKAGES_REFRESH, LINUX_PACKAGES_SCAN, LINUX_SOFTWARE_INSTALL, MAX_LINUX_TXN_OPS, type CatalogAction, type LinuxTxn,
} from '../actions/catalog';
import { decideUpdate, readRules, type ApprovalRecord, type ApprovalStatus, type LinuxSeverity } from './linux-updates';
import { LinuxRingsService } from './linux-rings.service';
import {
  PREVIEW_MAX_AGE_HOURS, PreviewInput, PreviewManyInput, ReasonInput, TxnRequestInput, eligibilityRefusal, manifestProblem, previewPackages, previewSummary,
  packagesSignature, progressOf, statusOfOutcome, terminalWithoutResult, unapprovedOps, type LinuxPackagesResult, type PackagesSignature, type RowForEligibility, type TxnKind, type TxnStatus,
} from './linux-packages';
import { openDeviceStatement } from '../actions/device-result';
import { pveInstallHold } from '../proxmox/pve-gate';
import { linkedGuestBackupHold } from '../proxmox/pve-backup-gate';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const isLinux = (platform: string | null | undefined) => (platform ?? '').toLowerCase().startsWith('linux');
type PkgRef = { name: string; arch: string; version: string };
type Control = { available: boolean; why: string | null };
type Offer = { ok: boolean; why: string | null };
const bad = (code: string, message: string) => new BadRequestException({ code, message });
const parseOr = <T>(r: { success: true; data: T } | { success: false; error: { issues: { path: PropertyKey[]; message: string }[] } }, code: string): T => {
  if (r.success) return r.data;
  throw bad(code, r.error.issues.slice(0, 3).map((i) => `${i.path.map(String).join('.')}: ${i.message}`).join('; ').slice(0, 400));
};

/**
 * The Linux package actions (0.259, §261, pm.linux-package-actions): scan,
 * refresh, preview, verify, download-only staging and install, each a signed
 * plan made by ActionsService.createPlan (nothing here writes a job or talks
 * to the signer), recorded as a LinuxPackageTxn with its package-level
 * history. The only writer of LinuxPackageTxn and LinuxPackageTxnItem.
 *
 * An install or a download names exactly one previewed transaction
 * (rem0te-linux-txn/1) of this device: every upgrade in it approved now at
 * exactly the version it installs (0.258's approvals and rules), nothing held
 * or excluded, the preview at most a day old, its hash, device and enrolment
 * identity checked; the worker re-simulates and refuses with
 * transaction_changed if anything differs.
 */
@Injectable()
export class LinuxPackagesService implements OnModuleInit {
  private readonly log = new Logger('LinuxPackages');
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    // Integration (0.261 on 0.259, pm.linux-install-ring-wiring): an install
    // waits for its Linux deployment ring, site limit and redundancy group.
    private readonly rings: LinuxRingsService,
  ) {}

  onModuleInit() {
    this.actions.onLinuxPackagesResult((jobId, endpointId, r) => this.recordResult(jobId, endpointId, r));
  }

  // ── Reading the device ───────────────────────────────────────────────────

  private async device(actor: ActorContext, endpointId: string) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    const ep = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const full = await this.prisma.endpoint.findUnique({
      where: { id: ep.id },
      select: { id: true, name: true, hostname: true, platform: true, customerId: true, tenantId: true, rustdeskNode: { select: { agentSecretHash: true, enrolmentSecretSha256: true } } },
    });
    if (!full?.customerId) throw new NotFoundException('Computer not found');
    const n = full.rustdeskNode;
    return { ...full, customerId: full.customerId, identity: n?.agentSecretHash ? identityDigest(n.agentSecretHash, n.enrolmentSecretSha256) : null };
  }

  /** Every inventory row of the device with the decision decideUpdate makes for it now. */
  private async rows(endpointId: string, customerId: string, now: Date): Promise<RowForEligibility[]> {
    const [pkgs, approvals, rs] = await Promise.all([
      this.prisma.linuxPackageUpdate.findMany({ where: { endpointId, customerId } }),
      this.prisma.linuxPackageApproval.findMany({ where: { endpointId, customerId, status: { in: ['requested', 'approved', 'denied', 'deferred'] } } }),
      this.prisma.linuxApprovalRuleSet.findUnique({ where: { customerId } }),
    ]);
    const rules = rs ? readRules(rs.rules) : null;
    return pkgs.map((p) => {
      const recs: ApprovalRecord[] = approvals.filter((a) => a.name === p.name && a.arch === p.arch).map((a) => ({
        id: a.id, version: a.version, repo: a.repo, kind: a.kind as ApprovalRecord['kind'], status: a.status as ApprovalStatus,
        requestedById: a.requestedById, decidedById: a.decidedById, decidedAt: a.decidedAt, reason: a.reason, deferUntil: a.deferUntil, expiresAt: a.expiresAt,
      }));
      const d = decideUpdate({
        name: p.name, arch: p.arch, candidate: p.candidate, repo: p.repo, source: p.source as 'worker_signed' | 'readonly_agent',
        security: p.security, severity: p.severity as LinuxSeverity | null, kernel: p.kernel, essential: p.essential, held: p.held, protected: p.protected, firstSeenAt: p.firstSeenAt,
      }, rules, recs, now);
      // decideUpdate's approved state is already bound to the exact version and repository (inForce).
      return { name: p.name, arch: p.arch, installed: p.installed, candidate: p.candidate, source: p.source, held: p.held, kernel: p.kernel, protected: p.protected, security: p.security, state: d.state };
    });
  }

  private async controls(actor: ActorContext, endpointId: string, inv: { source: string; pmCaps: unknown; pmKind?: string | null } | null): Promise<Record<'scan' | 'refresh' | 'preview' | 'download' | 'install' | 'verify' | 'software', Control>> {
    const one = async (a: CatalogAction, params: Record<string, unknown>): Promise<Control> => {
      if (!this.signer.configured()) return { available: false, why: 'No approval signer is configured, so no plan can be signed.' };
      try {
        const p = await this.actions.previewPlan(actor, a, [endpointId], params);
        const t = p.targets[0];
        if (!t) return { available: false, why: 'You cannot request actions on this device.' };
        return t.eligible ? { available: true, why: null } : { available: false, why: t.why };
      } catch (e) {
        if (e instanceof HttpException) return { available: false, why: ((e.getResponse() as { message?: string }).message ?? 'Not available.').toString() };
        throw e;
      }
    };
    const scanP = { mode: 'scan' };
    const [scan, refresh, download, install, software] = await Promise.all([
      one(LINUX_PACKAGES_SCAN, scanP), one(LINUX_PACKAGES_REFRESH, {}), one(LINUX_PACKAGES_DOWNLOAD, {}), one(LINUX_PACKAGES_INSTALL, {}),
      // 0.315: Install or remove a package; APK is refused by the worker, so it is not offered there.
      one(LINUX_SOFTWARE_INSTALL, {}),
    ]);
    const caps = (inv?.pmCaps ?? null) as { simulate?: boolean; downloadOnly?: boolean } | null;
    const signed = inv?.source === 'worker_signed';
    const needScan = 'The management worker has not sent a signed scan of this device yet: Scan now first.';
    const preview: Control = !scan.available ? scan : !signed ? { available: false, why: needScan } : caps?.simulate === false ? { available: false, why: 'This package manager cannot simulate a transaction.' } : scan;
    const dl: Control = !download.available ? download : !signed ? { available: false, why: needScan } : caps?.downloadOnly !== true ? { available: false, why: 'This package manager cannot download without installing (APK); install directly.' } : download;
    const ringHold = install.available && signed ? await this.rings.mayStart(endpointId) : null;
    const inst: Control = !install.available ? install : !signed ? { available: false, why: needScan } : ringHold ? { available: false, why: ringHold } : install;
    const apk = inv?.pmKind === 'apk';
    const sw: Control = !software.available ? software : apk ? { available: false, why: 'APK can pin a chosen version only by writing it into /etc/apk/world, so installing or removing one package this way is not offered on Alpine.' } : software;
    return { scan, refresh, preview, download: dl, install: inst, verify: scan, software: sw };
  }

  /** The Linux package card of one device: controls, eligible updates and recent transactions. computers:view. */
  async endpointView(actor: ActorContext, endpointId: string, now = new Date()) {
    const ep = await this.device(actor, endpointId);
    if (!isLinux(ep.platform)) return { linux: false, controls: null, eligible: { count: 0, packages: [] }, transactions: [], maxPackages: MAX_LINUX_TXN_OPS };
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id }, select: { source: true, pmCaps: true, pmKind: true } });
    const [controls, rows, txns] = await Promise.all([
      actor.machine ? Promise.resolve(null) : this.controls(actor, ep.id, inv),
      this.rows(ep.id, ep.customerId, now),
      this.prisma.linuxPackageTxn.findMany({ where: { endpointId: ep.id }, orderBy: { createdAt: 'desc' }, take: 20 }),
    ]);
    const eligible = rows.filter((r) => !eligibilityRefusal(r)).map((r) => ({ name: r.name, arch: r.arch, version: r.candidate, kernel: r.kernel, security: r.security }));
    return {
      linux: true, controls, eligible: { count: eligible.length, packages: eligible.slice(0, MAX_LINUX_TXN_OPS) },
      transactions: await this.views(txns, now, new Map([[ep.id, ep.hostname ?? ep.name]]), rows), maxPackages: MAX_LINUX_TXN_OPS,
    };
  }

  // ── Requests ─────────────────────────────────────────────────────────────

  /** One signed plan through createPlan, then its transaction row and audit row together. */
  private async request(actor: ActorContext, ep: { id: string; customerId: string; tenantId: string | null }, action: CatalogAction, params: Record<string, unknown>,
    t: { kind: TxnKind; reason: string; packages: PkgRef[]; previewOfId?: string; downloadOnly?: boolean; manifest?: LinuxTxn; windowHours?: number; window?: { notBefore: Date; notAfter: Date }; linuxSchedule?: LinuxScheduleBinding | null }, freshMethod: string | null,
    from: { pveRollout?: string } = {}) {
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not request Linux package actions.' });
    // A Linux deployment that names this computer holds its install to its ring, its site's limit and its
    // redundancy group (LinuxRingsService.mayStart, the same hold a reboot request meets). Integration.
    if (action.id === LINUX_PACKAGES_INSTALL.id) {
      const held = await this.rings.mayStart(ep.id);
      if (held) throw new ConflictException({ code: 'RING_HOLDS_INSTALL', message: held });
    }
    // 0.275 (§279, §280): a Proxmox VE node installs only as its rolling maintenance's install step; a container's
    // own worker waits while its node is maintained or a Method B change of it is in flight (proxmox/pve-gate.ts).
    if (action.id === LINUX_PACKAGES_INSTALL.id || action.id === LINUX_PACKAGES_DOWNLOAD.id) {
      const pve = await pveInstallHold(this.prisma, ep.id);
      if (pve) throw new ConflictException(pve);
    }
    // 0.276 (§281): an install by the worker inside a linked container meets its cluster's backup prerequisites.
    if (action.id === LINUX_PACKAGES_INSTALL.id) {
      const bk = await linkedGuestBackupHold(this.prisma, ep.id);
      if (bk) throw new ConflictException(bk);
    }
    if (t.manifest) {
      const dup = await this.prisma.linuxPackageTxn.findFirst({ where: { endpointId: ep.id, kind: t.kind, manifestSha256: t.manifest.manifestSha256, status: 'requested' }, select: { id: true } });
      if (dup) throw new ConflictException({ code: 'DUPLICATE_TRANSACTION', message: `This exact transaction already has a ${t.kind} waiting or running on this device. Wait for its result.`, txnId: dup.id });
    }
    const job = await this.actions.createPlan(actor, {
      action, endpointIds: [ep.id], params, reason: t.reason, startsInMinutes: 0, windowHours: Math.min(t.windowHours ?? 4, action.maxWindowHours ?? 24),
      ...(t.window ? { window: t.window } : {}), ...(t.linuxSchedule ? { linuxSchedule: t.linuxSchedule } : {}),
      origin: { kind: 'technician', ticketRef: null, via: 'portal' }, freshMethod,
      // 0.303: a rolling Proxmox VE maintenance's install step is a held plan (blackouts/blackout.ts).
      ...(from.pveRollout ? { pveRollout: { id: from.pveRollout } } : {}),
    });
    try {
      const txn = await this.prisma.$transaction(async (tx) => {
        const row = await tx.linuxPackageTxn.create({ data: {
          tenantId: ep.tenantId, customerId: ep.customerId, endpointId: ep.id, jobId: job.id, kind: t.kind, status: 'requested',
          requestedById: actor.userId, requestReason: t.reason, previewOfId: t.previewOfId ?? null, downloadOnly: t.downloadOnly ?? false,
          manifestSha256: t.manifest?.manifestSha256 ?? null, manifest: (t.manifest ?? Prisma.DbNull) as Prisma.InputJsonValue, packages: t.packages,
          kernel: t.manifest?.kernel ?? false,
        } });
        await tx.activityLog.create({ data: this.audit.entry({
          action: 'LINUX_PACKAGES_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId,
          resource: 'linux_package_txn', resourceId: row.id,
          meta: { endpointId: ep.id, kind: t.kind, jobId: job.id, action: `${action.id}@${action.version}`, packages: t.packages.length, manifestSha256: t.manifest?.manifestSha256 ?? null,
            previewOfId: t.previewOfId ?? null, kernel: t.manifest?.kernel ?? false, reason: t.reason, viaTechnicianAssignment: !!actor.technician },
        }) });
        return row;
      });
      return (await this.views([txn], new Date(), new Map([[ep.id, '']])))[0];
    } catch (e) {
      // The plan exists but its transaction does not: withdraw the plan rather than leave it unrecorded.
      await this.actions.cancel(actor, job.id).catch(() => undefined);
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'DUPLICATE_TRANSACTION', message: 'This exact transaction was requested at the same moment. Wait for its result.' });
      throw e;
    }
  }

  async scan(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const b = parseOr(ReasonInput.safeParse(raw), 'INVALID_REQUEST');
    const ep = await this.linuxDevice(actor, endpointId);
    return this.request(actor, ep, LINUX_PACKAGES_SCAN, { mode: 'scan' }, { kind: 'scan', reason: b.reason, packages: [] }, freshMethod);
  }

  async refresh(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const b = parseOr(ReasonInput.safeParse(raw), 'INVALID_REQUEST');
    const ep = await this.linuxDevice(actor, endpointId);
    return this.request(actor, ep, LINUX_PACKAGES_REFRESH, {}, { kind: 'refresh', reason: b.reason, packages: [] }, freshMethod);
  }

  private async linuxDevice(actor: ActorContext, endpointId: string) {
    const ep = await this.device(actor, endpointId);
    if (!isLinux(ep.platform)) throw new ConflictException({ code: 'NOT_LINUX', message: 'Linux package actions run on Linux devices only.' });
    return ep;
  }

  /** A preview (scan@1 mode preview) of all eligible updates or a selection, each at the exact version now eligible. */
  async preview(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null, previewOfId?: string) {
    const b = parseOr(PreviewInput.safeParse(raw), 'INVALID_REQUEST');
    const ep = await this.linuxDevice(actor, endpointId);
    const pk = previewPackages(await this.rows(ep.id, ep.customerId, new Date()), b.select);
    if (!pk.ok) throw new ConflictException({ code: pk.code, message: pk.message });
    return this.request(actor, ep, LINUX_PACKAGES_SCAN, { mode: 'preview', downloadOnly: b.downloadOnly, packages: pk.packages },
      { kind: 'preview', reason: b.reason, packages: pk.packages, downloadOnly: b.downloadOnly, previewOfId }, freshMethod);
  }

  /** Install-all-eligible on several devices of one customer: one preview plan per device, each its own manifest. */
  async previewMany(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const b = parseOr(PreviewManyInput.safeParse(raw), 'INVALID_REQUEST');
    await this.acl.assertBusinessInScope(actor, b.businessId);
    const results: { endpointId: string; ok: boolean; txnId?: string; code?: string; message?: string }[] = [];
    for (const id of [...new Set(b.endpointIds)]) {
      try {
        const ep = await this.device(actor, id);
        if (ep.customerId !== b.businessId) throw new NotFoundException('Computer not found');
        const v = await this.preview(actor, id, { reason: b.reason, downloadOnly: b.downloadOnly, select: 'all_eligible' }, freshMethod);
        results.push({ endpointId: id, ok: true, txnId: v.id });
      } catch (e) {
        if (!(e instanceof HttpException)) throw e;
        const r = e.getResponse() as { code?: string; message?: string } | string;
        results.push({ endpointId: id, ok: false, code: typeof r === 'string' ? 'REFUSED' : r.code ?? (e instanceof NotFoundException ? 'NOT_FOUND' : 'REFUSED'), message: typeof r === 'string' ? r : String(r.message ?? 'Refused.') });
      }
    }
    return { results };
  }

  private async txnFor(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Transaction not found');
    const t = await this.prisma.linuxPackageTxn.findUnique({ where: { id } });
    if (!t) throw new NotFoundException('Transaction not found');
    await this.acl.assertEndpointInScope(actor, t.endpointId, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Transaction not found'); });
    return t;
  }

  /** Why this preview cannot be installed (or downloaded) now, or null. */
  private installRefusal(p: LinuxPackageTxn, downloadOnly: boolean, ep: { id: string; identity: string | null }, rows: RowForEligibility[], now: Date): { code: string; message: string } | null {
    if (p.kind !== 'preview' || p.status !== 'succeeded' || !p.manifest) return { code: 'NOT_A_PREVIEW', message: 'Only a completed preview is installed or downloaded.' };
    if (p.downloadOnly !== downloadOnly) return { code: 'WRONG_PREVIEW', message: downloadOnly ? 'This preview is for an install; preview for download only first.' : 'This preview is for a download only; preview for install first.' };
    if (!p.completedAt || now.getTime() - p.completedAt.getTime() > PREVIEW_MAX_AGE_HOURS * 3_600_000) return { code: 'PREVIEW_STALE', message: `The preview is more than ${PREVIEW_MAX_AGE_HOURS} hours old. Preview again.` };
    if (!ep.identity) return { code: 'ENDPOINT_NOT_READY', message: 'This device has no enrolled identity.' };
    const problem = manifestProblem(p.manifest, { endpointId: ep.id, identity: ep.identity, downloadOnly });
    if (problem) return { code: 'MANIFEST_INVALID', message: `The preview cannot be installed: ${problem}. Preview again.` };
    const un = unapprovedOps(p.manifest as unknown as LinuxTxn, rows);
    if (un.length) return { code: 'NOT_APPROVED', message: `Not approved for these exact versions now (or held or excluded): ${un.slice(0, 10).join(', ')}${un.length > 10 ? ` and ${un.length - 10} more` : ''}. Approve them, or preview again.` };
    return null;
  }

  /** Install (or download) exactly one previewed transaction. */
  async fromPreview(actor: ActorContext, id: string, raw: unknown, kind: 'install' | 'download', freshMethod: string | null) {
    const b = parseOr(TxnRequestInput.safeParse(raw), 'INVALID_REQUEST');
    const p = await this.txnFor(actor, id);
    const ep = await this.linuxDevice(actor, p.endpointId);
    // 0.275: the Proxmox holds first, so a node or a container in maintenance says so before anything about its preview.
    const pve = await pveInstallHold(this.prisma, ep.id);
    if (pve) throw new ConflictException(pve);
    // 0.276 (§281): and a linked container's backup prerequisites, before anything about its preview (request() asks again).
    if (kind === 'install') {
      const bk = await linkedGuestBackupHold(this.prisma, ep.id);
      if (bk) throw new ConflictException(bk);
    }
    const why = this.installRefusal(p, kind === 'download', ep, await this.rows(ep.id, ep.customerId, new Date()), new Date());
    if (why) throw new ConflictException(why);
    const manifest = p.manifest as unknown as LinuxTxn;
    const action = kind === 'install' ? LINUX_PACKAGES_INSTALL : LINUX_PACKAGES_DOWNLOAD;
    return this.request(actor, ep, action, { manifest, bandwidthKBps: b.bandwidthKBps }, {
      kind, reason: b.reason, packages: manifest.ops.map((o) => ({ name: o.name, arch: o.arch, version: o.to })), previewOfId: p.id,
      downloadOnly: kind === 'download', manifest, windowHours: b.windowHours,
    }, freshMethod);
  }

  /**
   * Integration (0.260's maintenance sweep onto 0.259's actions, pm.linux-schedule-dispatch): what an open scan,
   * download or install window asks for on one computer, as the policy's last editor (`actor`), through the same
   * request path a person's request uses: createPlan, so people approve it, and the signer, blackouts and
   * containment all apply. The plan's window ends with the maintenance window (`notAfter`).
   *
   *  - scan: a scan plan.
   *  - download / install: the newest completed preview of the right kind that is still installable now
   *    (installRefusal: fresh, its manifest valid, every operation approved at exactly its version) and not
   *    already used, as an install or download of exactly that manifest; the ring gate applies (request).
   *    Without one, a preview of every eligible approved update is requested and the run is retried inside the
   *    window (not ok, retryable): nothing is installed that a person has not approved and the worker has not
   *    previewed. With nothing eligible, nothing is sent (ok, no plan).
   *
   * Never a person's step-up: freshMethod is null, so a customer in direct mode refuses it (assertDirectRequest).
   */
  async scheduled(actor: ActorContext, phase: 'scan' | 'download' | 'install', endpointId: string, notAfter: Date, bandwidthKBps: number | null, reason: string, now = new Date(), from: { pveRollout?: string } = {}, binding: LinuxScheduleBinding | null = null):
    Promise<{ ok: boolean; code: string; message: string; jobId?: string | null; retryable?: boolean }> {
    const ep = await this.linuxDevice(actor, endpointId);
    if (notAfter.getTime() - now.getTime() < 15 * 60_000) return { ok: false, code: 'window_too_short', message: 'Less than fifteen minutes of the window are left: nothing was asked for.', retryable: false };
    const action = phase === 'scan' ? LINUX_PACKAGES_SCAN : phase === 'download' ? LINUX_PACKAGES_DOWNLOAD : LINUX_PACKAGES_INSTALL;
    const end = new Date(Math.min(notAfter.getTime(), now.getTime() + (action.maxWindowHours ?? 24) * 3_600_000));
    const window = { notBefore: now, notAfter: end };
    const windowHours = Math.max(1, Math.ceil((end.getTime() - now.getTime()) / 3_600_000));
    const planned = (v: { job: { id: string } | null }, code: string, message: string) => ({ ok: true, code, message, jobId: v.job?.id ?? null });
    if (phase === 'scan') {
      const v = await this.request(actor, ep, LINUX_PACKAGES_SCAN, { mode: 'scan' }, { kind: 'scan', reason, packages: [], window, windowHours, linuxSchedule: binding }, null, from);
      return planned(v, 'scan_requested', 'A scan was requested for approval.');
    }
    const downloadOnly = phase === 'download';
    const rows = await this.rows(ep.id, ep.customerId, now);
    const previews = await this.prisma.linuxPackageTxn.findMany({
      where: { endpointId: ep.id, kind: 'preview', downloadOnly, status: 'succeeded', completedAt: { gt: new Date(now.getTime() - PREVIEW_MAX_AGE_HOURS * 3_600_000) } },
      orderBy: { completedAt: 'desc' }, take: 5,
    });
    for (const p of previews) {
      if (this.installRefusal(p, downloadOnly, ep, rows, now)) continue;
      const used = await this.prisma.linuxPackageTxn.findFirst({ where: { previewOfId: p.id, kind: phase, status: { notIn: ['refused', 'failed', 'canceled'] } }, select: { id: true } });
      if (used) continue;
      const manifest = p.manifest as unknown as LinuxTxn;
      const v = await this.request(actor, ep, action, { manifest, bandwidthKBps }, {
        kind: phase, reason, packages: manifest.ops.map((o) => ({ name: o.name, arch: o.arch, version: o.to })), previewOfId: p.id, downloadOnly, manifest, window, windowHours, linuxSchedule: binding,
      }, null, from);
      return planned(v, `${phase}_requested`, `The ${phase} of preview ${p.id} (${manifest.ops.length} package(s)) was requested for approval.`);
    }
    const pending = await this.prisma.linuxPackageTxn.findFirst({ where: { endpointId: ep.id, kind: 'preview', downloadOnly, status: 'requested' }, select: { id: true } });
    if (pending) return { ok: false, code: 'preview_pending', message: `Preview ${pending.id} has not run yet: the ${phase} is asked for once it has, inside this window.`, retryable: true };
    const pk = previewPackages(rows, 'all_eligible');
    if (!pk.ok) return { ok: true, code: 'nothing_eligible', message: `Nothing was sent: ${pk.message}`, jobId: null };
    const v = await this.request(actor, ep, LINUX_PACKAGES_SCAN, { mode: 'preview', downloadOnly, packages: pk.packages }, { kind: 'preview', reason, packages: pk.packages, downloadOnly, window, windowHours: Math.min(windowHours, LINUX_PACKAGES_SCAN.maxWindowHours ?? 24), linuxSchedule: binding }, null, from);
    return { ok: false, code: 'preview_requested', message: `No approved, previewed transaction yet: preview ${v.id} of ${pk.packages.length} approved update(s) was requested; the ${phase} is asked for inside this window once it has run.`, retryable: true };
  }

  /** Verify an install: scan@1 mode verify with its operations' versions, read from the package database. */
  async verify(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    const b = parseOr(ReasonInput.safeParse(raw), 'INVALID_REQUEST');
    const t = await this.txnFor(actor, id);
    if (t.kind !== 'install' || !t.manifest || t.status === 'requested') throw new ConflictException({ code: 'NOT_VERIFIABLE', message: 'Only an install that has a result is verified.' });
    const ep = await this.linuxDevice(actor, t.endpointId);
    const m = t.manifest as unknown as LinuxTxn;
    const packages = m.ops.map((o) => ({ name: o.name, arch: o.arch || m.arch, version: o.to }));
    return this.request(actor, ep, LINUX_PACKAGES_SCAN, { mode: 'verify', packages }, { kind: 'verify', reason: b.reason, packages, previewOfId: t.id }, freshMethod);
  }

  /** Retry safely: after a refused or failed install or download, a NEW preview of the same packages at the versions eligible now. */
  async retry(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    const b = parseOr(ReasonInput.safeParse(raw), 'INVALID_REQUEST');
    const t = await this.txnFor(actor, id);
    if (!['install', 'download'].includes(t.kind) || !['refused', 'failed'].includes(t.status)) throw new ConflictException({ code: 'NOT_RETRYABLE', message: 'Only a refused or failed install or download is retried, and always through a new preview.' });
    const ep = await this.linuxDevice(actor, t.endpointId);
    const asked = (t.packages as PkgRef[]).map((p) => `${p.name}\u0000${p.arch}`);
    const rows = await this.rows(ep.id, ep.customerId, new Date());
    // The upgrades it asked for (dependencies are resolved again), at the versions eligible now.
    const m = t.manifest as unknown as LinuxTxn | null;
    const upgrades = new Set((m?.ops ?? []).filter((o) => o.op === 'upgrade').map((o) => `${o.name}\u0000${o.arch}`));
    const pk = rows.filter((r) => asked.includes(`${r.name}\u0000${r.arch}`) && (upgrades.size === 0 || upgrades.has(`${r.name}\u0000${r.arch}`)) && !eligibilityRefusal(r))
      .map((r) => ({ name: r.name, arch: r.arch, version: r.candidate }));
    if (!pk.length) throw new ConflictException({ code: 'NOTHING_ELIGIBLE', message: 'None of these updates is approved and installable now.' });
    return this.preview(actor, ep.id, { reason: b.reason, downloadOnly: t.kind === 'download', select: { packages: pk } }, freshMethod, t.id);
  }

  async get(actor: ActorContext, id: string) {
    const t = await this.txnFor(actor, id);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: t.endpointId }, select: { name: true, hostname: true } });
    return (await this.views([t], new Date(), new Map([[t.endpointId, ep?.hostname ?? ep?.name ?? '']]), await this.rows(t.endpointId, t.customerId, new Date())))[0];
  }

  /** Installation history of one device, per package. computers:view. */
  async history(actor: ActorContext, endpointId: string, name?: string, arch?: string) {
    const ep = await this.device(actor, endpointId);
    const items = await this.prisma.linuxPackageTxnItem.findMany({
      where: { endpointId: ep.id, ...(name ? { name: String(name).slice(0, 200) } : {}), ...(arch ? { arch: String(arch).slice(0, 32) } : {}) },
      orderBy: { createdAt: 'desc' }, take: 200, include: { txn: { select: { id: true, kind: true, status: true, reason: true, createdAt: true, completedAt: true, manifestSha256: true } } },
    });
    return {
      items: items.map((i) => ({
        name: i.name, arch: i.arch, op: i.op, from: i.fromVersion, to: i.toVersion, outcome: i.outcome, installedAfter: i.installedAfter, at: i.createdAt.toISOString(),
        txn: { id: i.txn.id, kind: i.txn.kind, status: i.txn.status, reason: i.txn.reason, createdAt: i.txn.createdAt.toISOString(), completedAt: i.txn.completedAt?.toISOString() ?? null, manifestSha256: i.txn.manifestSha256 },
      })),
    };
  }

  /** A customer's recent transactions, on the devices this person sees. */
  async forCustomer(actor: ActorContext, businessId: unknown, now = new Date()) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NO_CAPABILITY', message: 'You need View devices.' });
    const visible = await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor, businessId), { customerId: businessId }] }, select: { id: true, name: true, hostname: true }, take: 5000 });
    const names = new Map(visible.map((e) => [e.id, e.hostname ?? e.name]));
    const txns = names.size ? await this.prisma.linuxPackageTxn.findMany({ where: { customerId: businessId, endpointId: { in: [...names.keys()] } }, orderBy: { createdAt: 'desc' }, take: 100 }) : [];
    return { transactions: await this.views(txns, now, names) };
  }

  // ── Views ────────────────────────────────────────────────────────────────

  private offers(t: LinuxPackageTxn, status: TxnStatus, rows: RowForEligibility[] | null, now: Date): Record<'install' | 'download' | 'retry' | 'verify', Offer> {
    const no = (why: string): Offer => ({ ok: false, why });
    const fromPreview = (dl: boolean): Offer => {
      if (t.kind !== 'preview') return no('Not a preview.');
      if (t.downloadOnly !== dl) return no(dl ? 'This preview is for an install.' : 'This preview is for a download only.');
      if (status !== 'succeeded' || !t.manifest) return no('The preview has no result yet.');
      if (!t.completedAt || now.getTime() - t.completedAt.getTime() > PREVIEW_MAX_AGE_HOURS * 3_600_000) return no(`The preview is more than ${PREVIEW_MAX_AGE_HOURS} hours old. Preview again.`);
      if (rows) { const un = unapprovedOps(t.manifest as unknown as LinuxTxn, rows); if (un.length) return no(`Not approved now at these exact versions: ${un.slice(0, 5).join(', ')}.`); }
      return { ok: true, why: null };
    };
    return {
      install: fromPreview(false),
      download: fromPreview(true),
      retry: ['install', 'download'].includes(t.kind) && ['refused', 'failed'].includes(status) ? { ok: true, why: null } : no('Retry is offered only after a refused or failed install or download, and previews again first.'),
      verify: t.kind === 'install' && ['succeeded', 'failed', 'uncertain'].includes(status) ? { ok: true, why: null } : no('Verification is offered for an install that has a result.'),
    };
  }

  private async views(txns: LinuxPackageTxn[], now: Date, names: Map<string, string>, rows?: RowForEligibility[]) {
    if (!txns.length) return [];
    const jobs = new Map((await this.prisma.actionJob.findMany({ where: { id: { in: txns.map((t) => t.jobId) } }, include: { targets: true } })).map((j) => [j.id, j as ActionJob & { targets: ActionTarget[] }]));
    const out = [];
    for (const t0 of txns) {
      let t = t0;
      const j = jobs.get(t.jobId) ?? null;
      const target = j?.targets.find((x) => x.endpointId === t.endpointId) ?? null;
      // A plan that ended with no device result (canceled, rejected, expired): record it once.
      const ended = t.status === 'requested' && j ? terminalWithoutResult(j.status) : null;
      if (ended) {
        const u = await this.prisma.linuxPackageTxn.updateMany({ where: { id: t.id, status: 'requested' }, data: { status: ended, reason: j!.statusReason?.slice(0, 200) ?? j!.status.toLowerCase(), completedAt: now } });
        if (u.count) t = { ...t, status: ended, completedAt: now };
      }
      const status = t.status as TxnStatus;
      const res = t.result as LinuxPackagesResult | null;
      const m = t.manifest as unknown as LinuxTxn | null;
      out.push({
        id: t.id, endpointId: t.endpointId, device: names.get(t.endpointId) ?? '', kind: t.kind,
        status: progressOf(status, j ? { status: j.status, targetStatus: target?.status ?? null } : null),
        job: j ? { id: j.id, status: j.status, approvalUrl: j.status === 'AWAITING_APPROVAL' ? j.approvalUrl : null, targetStatus: target?.status ?? null, notBefore: j.notBefore.toISOString(), notAfter: j.notAfter.toISOString() } : null,
        createdAt: t.createdAt.toISOString(), completedAt: t.completedAt?.toISOString() ?? null, requestReason: t.requestReason, requestedById: t.requestedById,
        downloadOnly: t.downloadOnly, manifestSha256: t.manifestSha256, kernel: t.kernel, previewOfId: t.previewOfId, packages: t.packages,
        preview: t.kind === 'preview' && m ? previewSummary(m, rows ?? [], t.downloadBytes === null ? null : Number(t.downloadBytes)) : null,
        result: t.status === 'requested' ? null : { reason: t.reason, detail: t.detail, ...(res ?? {}) },
        offers: this.offers(t, status, rows ?? null, now),
      });
    }
    return out;
  }

  // ── Results from the device ──────────────────────────────────────────────

  /**
   * A linux.packages.* result, after ActionsService stored it on the target.
   * A preview's manifest is checked here (hash, device, enrolment identity,
   * download-only flag, removals, and that it installs every asked package at
   * exactly the asked version); one that is not is recorded as failed
   * (manifest_invalid or candidate_changed) and can never be installed.
   */
  async recordResult(jobId: string, endpointId: string, r: AgentResult, now = new Date()) {
    const t = await this.prisma.linuxPackageTxn.findUnique({ where: { jobId } });
    if (!t || t.endpointId !== endpointId || t.status !== 'requested') return;
    const lp = r.linuxPackages ?? null;
    let status = statusOfOutcome(r.outcome);
    let reason = r.reason ?? null;
    let detail = r.detail ?? null;
    let manifest: LinuxTxn | null = null;
    const items: { name: string; arch: string; op: string; fromVersion: string | null; toVersion: string; outcome: string; installedAfter: string | null }[] = [];
    const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true, enrolmentSecretSha256: true } });
    const identity = node?.agentSecretHash ? identityDigest(node.agentSecretHash, node.enrolmentSecretSha256) : '';
    // 0.300 (pm.linux-txn-result-signature): the device's signed result
    // statement, under the key its first signed scan pinned (never the key
    // the envelope names), must carry the digest of exactly this
    // linuxPackages. Altered or another job's: never recorded as succeeded.
    const pin = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { source: true, keyIdentity: true, resultKey: true } });
    const pinnedKey = pin?.source === 'worker_signed' && identity && pin.keyIdentity === identity && pin.resultKey ? pin.resultKey : null;
    const signature: PackagesSignature = lp ? packagesSignature(pinnedKey && r.signed ? openDeviceStatement('result', r.signed, pinnedKey) : null, { jobId, outcome: r.outcome, linuxPackages: lp }, identity) : 'unverifiable';
    // 0.312 (pm.linux-txn-result-signature-required): a signed statement
    // without the package digest (a worker before 0.300) is no longer
    // recorded as before. No worker before 0.300 ever shipped with a Linux
    // package action to a deployed server, so every worker that can reach
    // this reports the digest; one that does not is not trusted.
    if (signature === 'absent') {
      status = 'uncertain'; reason = 'result_digest_missing';
      detail = 'The device\'s signed result carries no digest of its package-level result (a worker before 0.300), so that result is not trusted. Update the agent and verify.';
    } else if (signature === 'mismatch' || signature === 'invalid') {
      status = 'uncertain'; reason = 'result_signature_invalid';
      detail = signature === 'invalid'
        ? 'The device\'s signature over this result does not verify under the key pinned for it, so its package-level result is not trusted.'
        : 'The device\'s signed result does not match the package-level result received (another job, another outcome, another identity, or altered packages), so it is not trusted.';
    } else if (lp && lp.kind !== t.kind) {
      status = 'failed'; reason = 'result_kind_mismatch'; detail = `The device reported a ${lp.kind} result for a ${t.kind}.`;
    } else if (t.kind === 'preview' && status === 'succeeded') {
      const problem = !lp?.manifest ? 'no manifest was returned' : manifestProblem(lp.manifest, { endpointId, identity, downloadOnly: t.downloadOnly });
      const asked = t.packages as PkgRef[];
      const missing = lp?.manifest && !problem ? asked.filter((p) => !lp.manifest!.ops.some((o) => o.name === p.name && (o.arch === '' || o.arch === p.arch) && o.to === p.version)) : [];
      if (problem) { status = 'failed'; reason = 'manifest_invalid'; detail = `The preview's manifest was not accepted: ${problem}.`; }
      else if (missing.length) { status = 'failed'; reason = 'candidate_changed'; detail = `The simulation does not install ${missing.slice(0, 5).map((p) => `${p.name} ${p.version}`).join(', ')} at the version asked: scan and preview again.`; }
      else {
        manifest = lp!.manifest as LinuxTxn;
        for (const o of manifest.ops) items.push({ name: o.name, arch: o.arch, op: o.op, fromVersion: o.from, toVersion: o.to, outcome: 'planned', installedAfter: null });
      }
    } else if (t.kind === 'install' && lp) {
      for (const p of lp.packages) items.push({ name: p.name, arch: p.arch, op: (t.manifest as unknown as LinuxTxn | null)?.ops.find((o) => o.name === p.name)?.op ?? 'upgrade', fromVersion: lp.before.find((b) => b.name === p.name && b.arch === p.arch)?.version ?? null, toVersion: p.want, outcome: p.ok === true ? 'installed' : p.ok === false ? 'not_installed' : 'unverified', installedAfter: p.installed });
      // Success rests on the package database, never the exit code: a "succeeded" without verified true is not recorded as one.
      if (status === 'succeeded' && lp.verified !== true) { status = 'uncertain'; reason = 'verification_unknown'; detail = 'The device reported success without a package-database verification.'; }
    } else if (t.kind === 'download' && lp && status === 'succeeded') {
      for (const o of (t.manifest as unknown as LinuxTxn).ops) items.push({ name: o.name, arch: o.arch, op: o.op, fromVersion: o.from, toVersion: o.to, outcome: 'downloaded', installedAfter: null });
    } else if (t.kind === 'verify' && lp) {
      for (const p of lp.packages) items.push({ name: p.name, arch: p.arch, op: 'verify', fromVersion: null, toVersion: p.want, outcome: p.ok === true ? 'verified' : p.ok === false ? 'not_verified' : 'unverified', installedAfter: p.installed });
    } else if (t.kind === 'refresh' && status === 'succeeded' && lp?.refresh?.ok !== true) {
      status = 'failed'; reason = 'refresh_failed'; detail = 'The device reported success without a refresh that is known to have worked.';
    }
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.linuxPackageTxn.updateMany({ where: { id: t.id, status: 'requested' }, data: {
        status, reason: reason?.slice(0, 200) ?? null, detail: detail?.slice(0, 500) ?? null, result: (lp ?? Prisma.DbNull) as Prisma.InputJsonValue, completedAt: now,
        ...(manifest ? { manifest: manifest as unknown as Prisma.InputJsonValue, manifestSha256: manifest.manifestSha256, kernel: manifest.kernel, downloadBytes: lp?.downloadBytes === null || lp?.downloadBytes === undefined ? null : BigInt(lp.downloadBytes) } : {}),
      } });
      if (!u.count) return;
      if (items.length) await tx.linuxPackageTxnItem.createMany({ data: items.map((i) => ({ ...i, txnId: t.id, endpointId, customerId: t.customerId, createdAt: now })) });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_PACKAGES_RESULT', tenantId: t.tenantId ?? undefined, customerId: t.customerId, resource: 'linux_package_txn', resourceId: t.id,
        meta: { endpointId, jobId, kind: t.kind, status, reason, manifestSha256: manifest?.manifestSha256 ?? t.manifestSha256, verified: lp?.verified ?? null,
          packages: items.length, recovery: lp?.recovery ?? null, changes: lp?.changes.length ?? 0, packagesSignature: signature },
      }) });
    });
  }
}
