import { scheduledPlanWindow } from '../common/schedule';
import { BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, NotFoundException } from '@nestjs/common';
import { assertAssigned } from '../common/unassigned';
import { Prisma, type ActionJob, type ActionTarget, type SoftwareCatalogEntry, type SoftwareDeployment } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { RevocationRelay } from '../actions/revocations.controller';
import { SOFTWARE_INSTALL, SOFTWARE_REMOVE, SOFTWARE_UNINSTALL, SOFTWARE_VERSION_RE, SoftwareParams, planDirect, type CatalogAction } from '../actions/catalog';
import { Posture, MANAGER_LABEL } from '../patching/posture';
import { isLinuxPlatform, readOnlyAgentRefusal } from '../common/platform';
import {
  ArchiveEntryDto, BULK_MAX_PACKAGES, BulkFromWingetDto, CreateDeploymentDto, CreateEntryDto, FromWingetDto, ManifestPreviewDto, QuickInstallDto, ReasonDto, RemoveProgramDto, RequestRingDto, SingleDto, UpdateEntryDto,
  alreadyIn, archOf, autoSelectInstaller, bulkStatusOf, catalogMarks, complianceOf, deriveDetection, detectFromInventory, entryFor, entryName, evaluateSoftwareGate, evidenceFor, installedOf, inventoryRemovalState, nextRing, paramsOf, programsOf, removalHint, selectInstaller,
  type Arch, type CatalogMark, type SwGate, type SwGateTarget,
} from './definition';
import { fetchInstallerManifest } from './manifest';
import { CuratedInstallDto, PUBLISHER_CHECK_MIN_AGENT, curatedCatalog, curatedDetection, curatedView, type CuratedEntry } from './curated';
import { compareVersions as agentVersionCompare } from '../common/agent-contract';
import { WingetIndexService } from './winget-index.service';
import { SEARCH_LIMIT, SEARCH_RE, isBrowse, parseBrowse } from './winget-index';

/**
 * Software deployment (0.34): a catalog of allowlisted winget packages, each
 * pinned to one version and one installer SHA-256, and deployments of one
 * entry to one computer or ring by ring.
 *
 *   Catalog entry ─(fresh sign-in, audited)─▶ deployment ─ring 0 (canary)─▶ two approvals on the signer ─▶ agent
 *                                                       └─ring n: only once ring n−1 passed its gate
 *
 * Nothing here can approve, sign or upload. Installing goes through
 * ActionsService.createPlan as windows.software.install@1 /
 * windows.software.uninstall@1 — always high risk, two approvers on the
 * approval signer — and the computer re-checks the parameters, downloads
 * with winget, hashes the installer itself and refuses a mismatch.
 *
 * Who may do what:
 *   read the catalog   computers:view in the business (Platform Admin: any)
 *   change an entry    a business's own entries: its Business Owner (not
 *                      through a technician assignment) or a Platform Admin;
 *                      global entries: a Platform Admin. Always with a fresh
 *                      sign-in, always audited.
 *   deploy             whoever may request a high-risk action on every
 *                      computer named (AccessPolicyService.evaluateAction).
 */

const ACTIONS: Record<'install' | 'uninstall', CatalogAction> = { install: SOFTWARE_INSTALL, uninstall: SOFTWARE_UNINSTALL };
export const SOFTWARE_ACTION_IDS = [SOFTWARE_INSTALL.id, SOFTWARE_UNINSTALL.id, SOFTWARE_REMOVE.id];
const key = (a: CatalogAction) => `${a.id}@${a.version}`;
const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);

type Ring = { endpointIds: string[] };
type Job = ActionJob & { targets: ActionTarget[] };
type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface Availability { possible: boolean; reason: string | null; fix: string | null; warning: string | null }

/**
 * 0.317 (§328): a curated update asked for under a third-party policy: the
 * policy the signer holds, the version's deployment and ring, and the exact
 * window (inside the policy's). The signer decides it; nothing here does.
 */
export interface TpPlanContext { policyId: string; digest: string; policyName: string; deploymentId: string; ring: number; rings: number; window: { notBefore: Date; notAfter: Date } }

/**
 * 0.317 (§328): what a plan under a third-party policy carries instead: the
 * policy's window, the policy and the version's ring of its deployment in
 * the signed display (the signer checks both), and the signer's route for it.
 */
function thirdPartyPlanParts(tp: TpPlanContext, d: Pick<SoftwareDeployment, 'name' | 'display'>) {
  return {
    window: tp.window,
    display: {
      updates: [], deployment: { id: tp.deploymentId, name: d.name.slice(0, 120), ring: tp.ring, rings: tp.rings },
      policy: { id: tp.policyId, name: tp.policyName.slice(0, 120), digest: tp.digest },
      software: d.display as unknown as NonNullable<NonNullable<Parameters<ActionsService['createPlan']>[1]['display']>['software']>,
    },
    underPolicy: { policyId: tp.policyId, digest: tp.digest, evidence: null, kind: 'third_party' as const },
  };
}

/** A bulk add reads this many manifests at once: 25 one at a time could take minutes at the 10-second fetch bound. */
const BULK_CONCURRENCY = 4;
type BulkResult =
  | { packageId: string; status: 'added' | 'updated' | 'already'; in: 'global' | 'business'; entryId: string; version: string }
  | { packageId: string; status: 'refused'; code: string; message: string };

function bad(e: z.ZodError): never {
  throw new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
}

@Injectable()
export class SoftwareService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly relay: RevocationRelay,
    private readonly index: WingetIndexService,
  ) {}

  // ── Who may see and change an entry ───────────────────────────────────────

  private canRead(actor: ActorContext, e: Pick<SoftwareCatalogEntry, 'scope' | 'customerId'>): boolean {
    if (actor.isPlatformAdmin) return true;
    if (!actor.businessId || !this.acl.can(actor, CAP.COMPUTERS_VIEW)) return false;
    return e.scope === 'GLOBAL' || e.customerId === actor.businessId;
  }

  private canEdit(actor: ActorContext, e: Pick<SoftwareCatalogEntry, 'scope' | 'customerId'>): boolean {
    if (actor.isPlatformAdmin) return true;
    if (e.scope === 'GLOBAL') return false;
    // The business's own policy decision: its owner, in person.
    return !actor.technician && actor.businessId === e.customerId && this.acl.isBusinessOwner(actor);
  }

  private async entry(actor: ActorContext, id: string): Promise<SoftwareCatalogEntry & { customer: { name: string } | null }> {
    const e = Id.safeParse(id).success ? await this.prisma.softwareCatalogEntry.findUnique({ where: { id }, include: { customer: { select: { name: true } } } }) : null;
    // Another business's entry looks like a missing one.
    if (!e || !this.canRead(actor, e)) throw new NotFoundException('Catalog entry not found');
    return e;
  }

  /**
   * 0.58: what an automation policy installs or uninstalls, as its author sees
   * the entry now: the same params and display a deployment would carry.
   * Requests nothing; the signer refuses an archived (revoked) entry itself.
   */
  async automationTask(actor: ActorContext, entryId: string, operation: 'install' | 'uninstall', businessId: string) {
    const e = await this.entry(actor, entryId);
    if (e.archivedAt) throw new ConflictException({ code: 'ENTRY_ARCHIVED', message: 'This catalog entry is archived; it cannot be scheduled.' });
    if (e.scope === 'BUSINESS' && e.customerId !== businessId) throw new NotFoundException('Catalog entry not found');
    const display = {
      name: e.name.slice(0, 120), publisher: e.publisher?.slice(0, 120) ?? null, hashSource: e.hashSource === 'WINGET_PKGS' ? 'winget_pkgs' as const : 'admin_pasted' as const,
      manifestSha256: e.manifestSha256, entryId: e.id, entryRevision: e.revision,
    };
    return { action: ACTIONS[operation], params: paramsOf(e), display };
  }

  /** 0.58: is this entry still the one an automation policy names (not archived, same revision)? Null if so, else why not. */
  async automationEntryProblem(entryId: string, revision: number): Promise<string | null> {
    const e = await this.prisma.softwareCatalogEntry.findUnique({ where: { id: entryId }, select: { archivedAt: true, revision: true } });
    if (!e || e.archivedAt) return 'its catalog entry was archived; nothing from it is installed any more';
    if (e.revision !== revision) return 'its catalog entry changed since the policy was approved; make a new revision from the current entry';
    return null;
  }

  private view(actor: ActorContext, e: SoftwareCatalogEntry & { customer?: { name: string } | null }) {
    return {
      id: e.id, scope: e.scope.toLowerCase(), businessId: e.customerId, businessName: e.customer?.name ?? null,
      packageId: e.packageId, name: e.name, publisher: e.publisher, version: e.version, installerSha256: e.installerSha256,
      hashSource: e.hashSource === 'WINGET_PKGS' ? 'winget_pkgs' : 'admin_pasted', manifestUrl: e.manifestUrl, manifestSha256: e.manifestSha256,
      installerUrl: e.installerUrl, architecture: e.architecture, detection: e.detection, notes: e.notes, revision: e.revision,
      archivedAt: e.archivedAt, createdAt: e.createdAt, updatedAt: e.updatedAt, createdById: e.createdById, updatedById: e.updatedById,
      canEdit: this.canEdit(actor, e),
    };
  }

  // ── The catalog ───────────────────────────────────────────────────────────

  async list(actor: ActorContext, businessId?: string, includeArchived = false) {
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'The software catalog needs the View devices permission.' });
    const scope = this.acl.resolveScope(actor, businessId);
    const where: Prisma.SoftwareCatalogEntryWhereInput = {
      AND: [scope ? { OR: [{ scope: 'GLOBAL' }, { customerId: scope }] } : {}, includeArchived ? {} : { archivedAt: null }],
    };
    const rows = await this.prisma.softwareCatalogEntry.findMany({ where, orderBy: [{ scope: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: 500, include: { customer: { select: { name: true } } } });
    return {
      entries: rows.filter((e) => this.canRead(actor, e)).map((e) => this.view(actor, e)),
      you: {
        businessId: scope,
        canCreateBusiness: !!scope && (actor.isPlatformAdmin || (!actor.technician && this.acl.isBusinessOwner(actor))),
        canCreateGlobal: actor.isPlatformAdmin,
      },
      signerConfigured: this.signer.configured(),
    };
  }

  async get(actor: ActorContext, id: string) {
    const e = await this.entry(actor, id);
    const deployments = await this.prisma.softwareDeployment.findMany({ where: { entryId: e.id, ...(actor.isPlatformAdmin ? {} : { customerId: actor.businessId ?? '' }) }, orderBy: { createdAt: 'desc' }, take: 20, select: { id: true } });
    const out = [];
    for (const d of deployments) { try { out.push(await this.summary(actor, d.id)); } catch { /* a computer in it is not visible */ } }
    return { ...this.view(actor, e), deployments: out };
  }

  /** Read the winget-pkgs manifest for a package and version: what an entry's hash would be pinned to. */
  async previewManifest(actor: ActorContext, raw: unknown) {
    if (!actor.isPlatformAdmin && (actor.technician || !this.acl.isBusinessOwner(actor))) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Business Owner or a Platform Admin changes the software catalog.' });
    const p = ManifestPreviewDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const f = await fetchInstallerManifest(p.data.packageId, p.data.version);
    return { url: f.url, manifestSha256: f.sha256, packageIdentifier: f.manifest.packageIdentifier, packageVersion: f.manifest.packageVersion, installers: f.manifest.installers };
  }

  /** Resolve the pinned hash: from the manifest (recorded with its URL and digest), or as pasted. */
  private async pin(packageId: string, version: string, h: z.infer<typeof CreateEntryDto>['hash']) {
    if (h.source === 'admin_pasted') return { installerSha256: h.installerSha256, hashSource: 'ADMIN_PASTED' as const, manifestUrl: null, manifestSha256: null, installerUrl: null, architecture: null };
    const f = await fetchInstallerManifest(packageId, version);
    const sel = selectInstaller(f.manifest, h.architecture, h.installerSha256);
    if (!sel.ok) throw new ConflictException({ code: sel.code, message: sel.message, candidates: sel.candidates });
    return {
      installerSha256: sel.installer.installerSha256!, hashSource: 'WINGET_PKGS' as const, manifestUrl: f.url.slice(0, 500), manifestSha256: f.sha256,
      installerUrl: sel.installer.installerUrl?.slice(0, 500) ?? null, architecture: sel.installer.architecture,
    };
  }

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = CreateEntryDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    let customerId: string | null = null;
    if (d.scope === 'global') {
      if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin adds to the global catalog.' });
    } else {
      customerId = this.acl.requireScope(actor, d.businessId);
      if (!this.canEdit(actor, { scope: 'BUSINESS', customerId })) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only this customer\'s Business Owner or a Platform Admin changes its software catalog.' });
      const biz = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, isArchived: true } });
      if (!biz || biz.isArchived) throw new NotFoundException('Business not found');
    }
    // What a computer will be told to install is decided here: fresh, every time.
    assertFresh(freshMethod, { action: 'software.catalog' });
    const pinned = await this.pin(d.packageId, d.version, d.hash);
    paramsOf({ packageId: d.packageId, version: d.version, installerSha256: pinned.installerSha256, detection: d.detection });
    let e: SoftwareCatalogEntry;
    try {
      e = await this.prisma.softwareCatalogEntry.create({
        data: {
          scope: d.scope === 'global' ? 'GLOBAL' : 'BUSINESS', customerId, tenantId: actor.tenantId ?? null, packageId: d.packageId, name: d.name, publisher: d.publisher ?? null,
          version: d.version, ...pinned, detection: d.detection as Prisma.InputJsonValue, notes: d.notes ?? null, createdById: actor.userId, updatedById: actor.userId,
        },
      });
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') throw new ConflictException({ code: 'ENTRY_EXISTS', message: `${d.packageId} is already in this catalog. Change that entry instead.` });
      throw err;
    }
    await this.audit.log({
      tenantId: actor.tenantId ?? undefined, customerId: customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      action: 'SOFTWARE_CATALOG_CREATED', resource: 'software_catalog_entry', resourceId: e.id,
      meta: { scope: d.scope, packageId: e.packageId, version: e.version, installerSha256: e.installerSha256, hashSource: e.hashSource, manifestUrl: e.manifestUrl, manifestSha256: e.manifestSha256, detection: d.detection, revision: e.revision },
    });
    return this.view(actor, e);
  }

  async update(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    const e = await this.entry(actor, id);
    if (!this.canEdit(actor, e)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: e.scope === 'GLOBAL' ? 'Only a Platform Admin changes the global catalog.' : 'Only this business\'s Business Owner or a Platform Admin changes its software catalog.' });
    if (e.archivedAt) throw new ConflictException({ code: 'ENTRY_ARCHIVED', message: 'This entry is archived.' });
    const p = UpdateEntryDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    assertFresh(freshMethod, { action: 'software.catalog' });
    const pinned = await this.pin(e.packageId, d.version, d.hash);
    paramsOf({ packageId: e.packageId, version: d.version, installerSha256: pinned.installerSha256, detection: d.detection });
    const r = await this.prisma.softwareCatalogEntry.updateMany({
      where: { id: e.id, revision: d.expectedRevision, archivedAt: null },
      data: { name: d.name, publisher: d.publisher ?? null, version: d.version, ...pinned, detection: d.detection as Prisma.InputJsonValue, notes: d.notes ?? null, updatedById: actor.userId, revision: { increment: 1 } },
    });
    if (!r.count) throw new ConflictException({ code: 'ENTRY_CHANGED', message: 'Someone changed this entry since you opened it. Reload it and make your change again.' });
    const after = (await this.prisma.softwareCatalogEntry.findUnique({ where: { id: e.id }, include: { customer: { select: { name: true } } } }))!;
    await this.audit.log({
      tenantId: e.tenantId ?? actor.tenantId ?? undefined, customerId: e.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      action: 'SOFTWARE_CATALOG_UPDATED', resource: 'software_catalog_entry', resourceId: e.id,
      meta: {
        packageId: e.packageId, revision: after.revision,
        before: { version: e.version, installerSha256: e.installerSha256, hashSource: e.hashSource, manifestSha256: e.manifestSha256, detection: e.detection },
        after: { version: after.version, installerSha256: after.installerSha256, hashSource: after.hashSource, manifestSha256: after.manifestSha256, detection: after.detection },
      },
    });
    return this.view(actor, after);
  }

  async archive(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    const e = await this.entry(actor, id);
    if (!this.canEdit(actor, e)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only whoever may change this catalog can archive its entries.' });
    const p = ArchiveEntryDto.safeParse(raw);
    if (!p.success) bad(p.error);
    assertFresh(freshMethod, { action: 'software.catalog' });
    if (e.archivedAt || e.revision !== p.data.expectedRevision) throw new ConflictException({ code: 'ENTRY_CHANGED', message: 'This entry changed or was archived since you opened it.' });
    // 0.36: archiving revokes the entry on the approval signer first, for
    // good. Its next signed revocation statement names the entry, and an
    // agent then refuses an install from it that was signed before the
    // archive and is still inside its window. Without a signer no software
    // plan was ever signed, so there is nothing to revoke. If the signer does
    // not answer, nothing is archived: archiving here alone would leave
    // delivered plans runnable.
    let revokedOnSigner = false;
    if (this.signer.configured()) {
      const rv = await this.signer.revokeSoftware(e.id, p.data.reason);
      if (rv.status !== 200 || rv.body.status !== 'REVOKED') throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', message: rv.body.message ?? rv.body.error ?? 'The approval signer did not revoke the entry, so it was not archived.' });
      revokedOnSigner = true;
      this.relay.invalidate();
    }
    const r = await this.prisma.softwareCatalogEntry.updateMany({ where: { id: e.id, revision: p.data.expectedRevision, archivedAt: null }, data: { archivedAt: new Date(), updatedById: actor.userId, revision: { increment: 1 } } });
    if (!r.count) throw new ConflictException({ code: 'ENTRY_CHANGED', message: 'This entry changed or was archived since you opened it.' });
    await this.audit.log({
      tenantId: e.tenantId ?? actor.tenantId ?? undefined, customerId: e.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      action: 'SOFTWARE_CATALOG_ARCHIVED', resource: 'software_catalog_entry', resourceId: e.id, meta: { packageId: e.packageId, version: e.version, reason: p.data.reason, revokedOnSigner },
    });
    return this.view(actor, (await this.prisma.softwareCatalogEntry.findUnique({ where: { id: e.id } }))!);
  }

  // ── Whether a computer can take a software plan ───────────────────────────

  /** Posture managers that also manage software (ConfigMgr); Intune app management is seen only by the agent. */
  private async managersOf(endpointId: string): Promise<string[]> {
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchPosture: true } });
    const p = Posture.safeParse(inv?.patchPosture);
    return p.success ? p.data.managers.filter((m) => m === 'configmgr') : [];
  }

  /** The newest software result on this computer that refused because something else manages its software. */
  private async lastAgentSays(endpointId: string) {
    const t = await this.prisma.actionTarget.findFirst({
      where: { endpointId, job: { actionId: { in: SOFTWARE_ACTION_IDS } }, resultAt: { not: null } },
      orderBy: { resultAt: 'desc' }, select: { outcome: true, statusReason: true, resultAt: true, result: true },
    });
    return t;
  }

  /**
   * Why this person cannot put this computer in a software plan now, or null.
   * The same checks as a request; asked again when the request arrives and
   * once more by createPlan.
   */
  async availability(actor: ActorContext, ep: Ep, action: CatalogAction, opts: { online?: boolean } = {}): Promise<Availability> {
    const no = (reason: string, fix: string | null = null): Availability => ({ possible: false, reason, fix, warning: null });
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true, linuxWorkerSeenAt: true } });
    // 0.309.2 (pm.software-install, Linux): no winget on Linux; software is installed as the distribution's package updates, through the management worker.
    if (isLinuxPlatform(full?.platform) && full?.linuxWorkerSeenAt) return no('Linux has no winget: software here is installed as the package updates the distribution offers, previewed and pinned, through the management worker (linux.packages.install).', 'Open the Patches tab, preview the Linux updates and request the install.');
    const ro = readOnlyAgentRefusal(full?.platform, 'install software');
    if (ro) return no(ro.message);
    const notReady = this.actions.readiness(ep, key(action));
    if (notReady) return no(notReady, /legacy agent/i.test(notReady) ? 'Switch this computer to the signed channel (Patching setup, step 2).' : /no signed agent build/i.test(notReady) ? 'Publish a signed release (Patching setup, step 1).' : /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.34.' : 'Let it update to the published signed build.');
    const managers = await this.managersOf(ep.id);
    const last = await this.lastAgentSays(ep.id);
    if (managers.length || last?.statusReason === 'managed_elsewhere') {
      const who = managers.length ? managers.map((m) => MANAGER_LABEL[m as keyof typeof MANAGER_LABEL] ?? m).join(', ') : ((last?.result as { observed?: { managers?: string } } | null)?.observed?.managers ?? 'another management tool');
      return no(`Software on this computer is managed by ${who}; its agent refuses software plans.`, 'Deploy it from there.');
    }
    if (opts.online !== false && !full?.isOnline) return no('The computer is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok) return no(d.message, d.reason === 'action_not_granted' ? 'Ask someone whose access includes higher-risk requests.' : null);
    const blocking = await this.actions.blocking(ep.id, action.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier run on this computer has an uncertain outcome.' : `A ${action.id === SOFTWARE_INSTALL.id ? 'software install' : action.id === SOFTWARE_REMOVE.id ? 'program removal' : 'software uninstall'} on this computer is already ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Reconcile it on its deployment page first.' : 'Wait for it to finish, or cancel it.');
    const warning = last && (last.statusReason === 'winget_unavailable' || last.statusReason === 'winget_too_old')
      ? `When it last ran a software plan (${last.resultAt!.toISOString().slice(0, 10)}), this computer reported winget ${last.statusReason === 'winget_too_old' ? 'too old (App Installer before 1.7)' : 'not available'}. Update App Installer first, or the plan will not run.`
      : null;
    return { possible: true, reason: null, fix: null, warning };
  }

  // ── One computer's Software tab ───────────────────────────────────────────

  async endpointSoftware(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    if (!ep || !ep.customerId) throw new NotFoundException('Computer not found');
    const now = new Date();
    const [entries, inv, targets] = await Promise.all([
      this.prisma.softwareCatalogEntry.findMany({ where: { archivedAt: null, OR: [{ scope: 'GLOBAL' }, { customerId: ep.customerId }] }, orderBy: [{ name: 'asc' }, { id: 'asc' }], take: 500 }),
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { software: true, collectedAt: true, osArch: true } }),
      this.prisma.actionTarget.findMany({
        where: { endpointId, job: { actionId: { in: SOFTWARE_ACTION_IDS } } }, orderBy: { createdAt: 'desc' }, take: 100,
        select: { status: true, statusReason: true, outcome: true, result: true, resultAt: true, createdAt: true, jobId: true, job: { select: { actionId: true, params: true, status: true, softwareDeploymentId: true } } },
      }),
    ]);
    const programs = programsOf(inv?.software);
    const avail = { install: await this.availability(actor, ep, SOFTWARE_INSTALL), uninstall: await this.availability(actor, ep, SOFTWARE_UNINSTALL), remove: await this.availability(actor, ep, SOFTWARE_REMOVE) };
    const readable = entries.filter((e) => this.canRead(actor, e));
    // 0.41: every installed program, with what would remove it: its catalog
    // entry's uninstall when an entry describes it, else windows.software.remove
    // when the inventory says it can be removed silently.
    const removals = targets.filter((t) => t.job.actionId === SOFTWARE_REMOVE.id);
    const all = installedOf(inv?.software).slice(0, 500);
    const installed = all.map((p) => {
      // 0.42: RustDesk and Rem0te are never offered, not even through a catalog entry.
      const hint = removalHint(p);
      const e = hint.code === 'protected' ? null : entryFor(p, readable);
      const last = p.key ? removals.find((t) => { const q = t.job.params as { key?: string; view?: string } | null; return q?.key === p.key && q?.view === p.view; }) : undefined;
      return {
        name: p.name, version: p.version, publisher: p.publisher, key: p.key, view: p.view,
        entryId: e?.id ?? null, removal: e ? { possible: true, method: 'catalog' as const, reason: null, code: null } : hint,
        last: last ? { jobId: last.jobId, status: last.status, outcome: last.outcome, reason: last.statusReason, at: last.resultAt ?? last.createdAt } : null,
      };
    });
    return {
      inventoryAt: inv?.collectedAt ?? null,
      install: avail.install, uninstall: avail.uninstall, remove: avail.remove,
      // 0.40: how this business's requests are approved on the signer ('direct', 'signed', or null with no signer).
      approval: await this.actions.approvalModeFor(actor, endpointId),
      architecture: archOf(inv?.osArch),
      installed,
      // 0.42: one banner for the list — an inventory from before the 0.41
      // agent has no keys, one from the 0.41 collector no removal kinds.
      inventory: inventoryRemovalState(all),
      entries: readable.map((e) => {
        const mine = targets.filter((t) => (t.job.params as { packageId?: string } | null)?.packageId === e.packageId);
        const c = complianceOf(evidenceFor(e, inv?.collectedAt ?? null, programs, mine), now);
        const last = mine[0];
        return {
          id: e.id, name: e.name, publisher: e.publisher, packageId: e.packageId, version: e.version, scope: e.scope.toLowerCase(), detection: e.detection,
          compliance: c.state, stale: c.stale, evidence: c.evidence ? { source: c.evidence.source, at: c.evidence.at, state: c.evidence.state, version: c.evidence.version } : null,
          last: last ? { jobId: last.jobId, operation: last.job.actionId === SOFTWARE_INSTALL.id ? 'install' : 'uninstall', status: last.status, outcome: last.outcome, reason: last.statusReason, at: last.resultAt ?? last.createdAt, deploymentId: last.job.softwareDeploymentId } : null,
        };
      }),
    };
  }

  /** "Install" / "Uninstall" on one computer: a one-computer deployment, one ring, the usual two approvals. */
  async single(actor: ActorContext, endpointId: string, entryId: string, operation: string, raw: unknown, freshMethod?: string | null, internal?: { thirdParty?: TpPlanContext }) {
    if (operation !== 'install' && operation !== 'uninstall') throw new NotFoundException();
    const p = SingleDto.safeParse(raw);
    if (!p.success) bad(p.error);
    // 0.186 (§176, R01): computers:view (the route's) from the grant on this computer; the request itself is evaluateAction's.
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    // 0.57 (§70): nothing is installed on or removed from an unassigned computer.
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const st = await this.availability(actor, ep, ACTIONS[operation]);
    if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    const e = await this.entry(actor, entryId);
    // 0.317 (§328): a plan under a third-party policy was decided when the policy was approved (as a Windows patch policy's ring).
    if (!internal?.thirdParty) await this.actions.assertDirectFresh(ep.customerId, freshMethod);
    const d = await this.build(actor, { entryId: e.id, operation, rings: [[endpointId]], soakHours: 0, failureThreshold: 0, windowHours: p.data.windowHours, name: `${operation === 'install' ? 'Install' : 'Uninstall'} ${e.name} on ${(ep.hostname ?? ep.name).slice(0, 60)}`.slice(0, 120) }, true);
    return this.requestRing(actor, d.id, 0, { reason: p.data.reason, startsInMinutes: p.data.startsInMinutes, ...(p.data.schedule ? { schedule: p.data.schedule } : {}) }, freshMethod, internal);
  }

  // ── The winget catalog: search, add, one-click install (0.41) ──────────────

  /** Search the copy of the winget community index. Reading it needs what reading the catalog needs. */
  async wingetSearch(actor: ActorContext, q: string | undefined, browse?: Record<string, unknown>) {
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'The software catalog needs the View devices permission.' });
    if (browse && isBrowse(browse)) return this.wingetBrowse(actor, { ...browse, q });
    const s = (q ?? '').trim();
    const index = await this.index.status();
    if (s.length < 2) return { query: s, results: [], index };
    if (!SEARCH_RE.test(s)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Search with letters, digits, spaces and . + _ - (2 to 64 characters).' });
    return { query: s, results: await this.index.search(s, SEARCH_LIMIT), index };
  }

  /** A Platform Admin reads the index now, instead of waiting for the daily sweep. */
  async wingetRefresh(actor: ActorContext, now = new Date()) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin reads the winget index on demand.' });
    const st = await this.index.status();
    if (st.refreshing) throw new ConflictException({ code: 'INDEX_REFRESHING', message: 'The index is being read now.' });
    if (st.refreshedAt && now.getTime() - st.refreshedAt.getTime() < 3_600_000) throw new ConflictException({ code: 'INDEX_FRESH', message: 'The index was read less than an hour ago.' });
    await this.audit.log({ tenantId: actor.tenantId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent, action: 'WINGET_INDEX_REFRESH_REQUESTED', resource: 'winget_index', resourceId: 'winget', meta: { previous: st.refreshedAt, packages: st.packages } });
    try { await this.index.refresh(now); } catch (e) {
      throw new ConflictException({ code: 'INDEX_NOT_READ', message: `The index was not read: ${((e as Error).message ?? '').slice(0, 300)}. The previous copy is still searched.` });
    }
    return this.index.status();
  }

  /**
   * What a catalog entry for this package would pin, from the index and the
   * version's winget-pkgs manifest: the machine-scope installer winget would
   * choose on this architecture, its SHA-256, and a detection rule from what
   * the manifest says the installer registers. Refused, with a code, when
   * any of those cannot be decided; never guessed.
   */
  private async resolveWinget(packageId: string, version: string | undefined, arch: Arch, curated?: CuratedEntry) {
    const row = await this.index.lookup(packageId);
    if (!row && !version) throw new NotFoundException({ code: 'PACKAGE_NOT_IN_INDEX', message: `${packageId} is not in the winget index this server holds. Check the id, or name a version.` });
    const id = row?.packageId ?? packageId;
    const v = version ?? row!.latestVersion;
    if (!SOFTWARE_VERSION_RE.test(v)) throw new ConflictException({ code: 'VERSION_NOT_INSTALLABLE', message: `${id}'s version "${v.slice(0, 64)}" has characters the agent refuses; it cannot be pinned.` });
    const f = await fetchInstallerManifest(id, v);
    const sel = autoSelectInstaller(f.manifest, arch);
    if (!sel.ok) throw new ConflictException({ code: sel.code, message: sel.message, candidates: sel.candidates });
    // 0.255 (§257): a curated application's own rule; anything else is derived from the manifest.
    const detection = curated ? curatedDetection(curated, sel.installer, v) : deriveDetection(sel.installer, v);
    if (!detection && curated) throw new ConflictException({ code: 'NO_DETECTION', message: `${curated.name}'s detection rule takes its version from what ${id} ${v}'s manifest says the installer registers, and the manifest does not say. It cannot be installed from the curated catalog at this version.` });
    if (!detection) throw new ConflictException({ code: 'NO_DETECTION', message: `${id} ${v}'s manifest does not say what the installer registers in Programs and Features, so no detection rule can be derived. Add it on Automation → Software catalog with a rule written by hand.` });
    return {
      packageId: id, version: v, name: curated ? curated.name : entryName(row?.name, id), publisher: curated?.publisher ?? null, detection,
      pinned: {
        installerSha256: sel.installer.installerSha256!, hashSource: 'WINGET_PKGS' as const, manifestUrl: f.url.slice(0, 500), manifestSha256: f.sha256,
        installerUrl: sel.installer.installerUrl?.slice(0, 500) ?? null, architecture: sel.installer.architecture,
      },
      installer: { architecture: sel.installer.architecture, scope: sel.installer.scope, installerType: sel.installer.installerType, locale: sel.installer.locale, alternatives: sel.alternatives },
    };
  }

  /**
   * The live entry an install of this package uses in this business: one
   * already pinned to exactly this version and installer (global or the
   * business's own), else the business's own entry, created or moved to it.
   * Writing needs whoever may change the business's catalog and a fresh
   * sign-in, and is audited like any catalog change.
   */
  private async wingetEntry(actor: ActorContext, customerId: string | null, r: Awaited<ReturnType<SoftwareService['resolveWinget']>>, freshMethod: string | null, via: string, standing = false) {
    const live = await this.prisma.softwareCatalogEntry.findMany({
      where: { archivedAt: null, packageId: { equals: r.packageId, mode: 'insensitive' }, ...(customerId ? { OR: [{ scope: 'GLOBAL' as const }, { customerId }] } : { scope: 'GLOBAL' as const }) },
      include: { customer: { select: { name: true } } },
    });
    const same = live.find((e) => e.version === r.version && e.installerSha256 === r.pinned.installerSha256);
    if (same) return { entry: same, change: 'reused' as const };
    const scope = customerId ? { scope: 'BUSINESS' as const, customerId } : { scope: 'GLOBAL' as const, customerId: null };
    if (!this.canEdit(actor, scope)) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: customerId ? `${r.packageId} ${r.version} is not in this business's catalog, and adding it is for its Business Owner or a Platform Admin.` : 'Only a Platform Admin adds to the global catalog.' });
    }
    // 0.264 (§267): the third-party sweep acts on the customer's saved setting, which its author saved with a fresh sign-in; it has none of its own. Still canEdit above.
    if (!standing) assertFresh(freshMethod, { action: 'software.catalog' });
    paramsOf({ packageId: r.packageId, version: r.version, installerSha256: r.pinned.installerSha256, detection: r.detection });
    const own = live.find((e) => (customerId ? e.customerId === customerId : e.scope === 'GLOBAL'));
    // One live entry per package per catalog: moving it to another version is
    // what an upgrade is, but repinning the same version to another installer
    // (another architecture, or over a pasted hash) would silently change what
    // every other computer of the business is told to install.
    if (own && own.version === r.version) {
      throw new ConflictException({ code: 'ENTRY_PINS_ANOTHER_INSTALLER', message: `This catalog's ${own.packageId} ${own.version} entry pins ${own.architecture ? `the ${own.architecture} installer` : 'a pasted hash'}, not the ${r.pinned.architecture ?? 'chosen'} one this device needs. Change the entry on Automation → Software catalog, or deploy it from there.` });
    }
    if (own) {
      const u = await this.prisma.softwareCatalogEntry.updateMany({
        where: { id: own.id, revision: own.revision, archivedAt: null },
        data: { version: r.version, ...r.pinned, detection: r.detection as Prisma.InputJsonValue, updatedById: actor.userId, revision: { increment: 1 } },
      });
      if (!u.count) throw new ConflictException({ code: 'ENTRY_CHANGED', message: 'This package\'s catalog entry changed while it was being updated. Try again.' });
      const after = (await this.prisma.softwareCatalogEntry.findUnique({ where: { id: own.id }, include: { customer: { select: { name: true } } } }))!;
      await this.audit.log({
        tenantId: own.tenantId ?? actor.tenantId ?? undefined, customerId: own.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
        action: 'SOFTWARE_CATALOG_UPDATED', resource: 'software_catalog_entry', resourceId: own.id,
        meta: {
          packageId: own.packageId, revision: after.revision, via,
          before: { version: own.version, installerSha256: own.installerSha256, hashSource: own.hashSource, manifestSha256: own.manifestSha256, detection: own.detection },
          after: { version: after.version, installerSha256: after.installerSha256, hashSource: after.hashSource, manifestSha256: after.manifestSha256, detection: after.detection },
        },
      });
      return { entry: after, change: 'updated' as const };
    }
    let e: SoftwareCatalogEntry;
    try {
      e = await this.prisma.softwareCatalogEntry.create({
        data: { ...scope, tenantId: actor.tenantId ?? null, packageId: r.packageId, name: r.name, publisher: r.publisher, version: r.version, ...r.pinned, detection: r.detection as Prisma.InputJsonValue, notes: null, createdById: actor.userId, updatedById: actor.userId },
      });
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') throw new ConflictException({ code: 'ENTRY_EXISTS', message: `${r.packageId} was just added to this catalog. Try again.` });
      throw err;
    }
    await this.audit.log({
      tenantId: actor.tenantId ?? undefined, customerId: customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      action: 'SOFTWARE_CATALOG_CREATED', resource: 'software_catalog_entry', resourceId: e.id,
      meta: { scope: customerId ? 'business' : 'global', packageId: e.packageId, version: e.version, installerSha256: e.installerSha256, hashSource: e.hashSource, manifestUrl: e.manifestUrl, manifestSha256: e.manifestSha256, detection: r.detection, revision: e.revision, via },
    });
    return { entry: { ...e, customer: null }, change: 'created' as const };
  }

  /** "Add to catalog" from the winget search (Automation → Software catalog). */
  async addFromWinget(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = FromWingetDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    let customerId: string | null = null;
    if (d.scope === 'global') {
      if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin adds to the global catalog.' });
    } else {
      customerId = this.acl.requireScope(actor, d.businessId);
      if (!this.canEdit(actor, { scope: 'BUSINESS', customerId })) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only this customer\'s Business Owner or a Platform Admin changes its software catalog.' });
      const biz = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { isArchived: true } });
      if (!biz || biz.isArchived) throw new NotFoundException('Business not found');
    }
    assertFresh(freshMethod, { action: 'software.catalog' });
    const r = await this.resolveWinget(d.packageId, d.version, d.architecture);
    const w = await this.wingetEntry(actor, customerId, r, freshMethod, 'winget_search');
    return { entry: this.view(actor, w.entry), change: w.change, installer: r.installer };
  }

  // ── Browsing the index and building a catalog by selection (0.43) ─────────

  /**
   * The business a browse marks, or a bulk add writes. A Platform Admin
   * names any business, or none (the global catalog only); everyone else is
   * their own business. Another business, or one that is archived or does
   * not exist, looks like a missing one.
   */
  private async catalogBusiness(actor: ActorContext, businessId: unknown): Promise<{ id: string; name: string } | null> {
    let id: string | null;
    if (businessId !== undefined && businessId !== null && businessId !== '') {
      if (typeof businessId !== 'string' || !Id.safeParse(businessId).success) throw new NotFoundException('Business not found');
      if (!actor.isPlatformAdmin && businessId !== actor.businessId) throw new NotFoundException('Business not found');
      id = businessId;
    } else {
      id = actor.isPlatformAdmin ? null : actor.businessId ?? null;
    }
    if (!id) return null;
    const biz = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, isArchived: true } });
    if (!biz || biz.isArchived) throw new NotFoundException('Business not found');
    return { id: biz.id, name: biz.name };
  }

  /** Live entries for these packages in the global catalog and (if named) one business's. */
  private async liveFor(packageIds: string[], businessId: string | null) {
    if (!packageIds.length) return [];
    return this.prisma.softwareCatalogEntry.findMany({
      where: {
        archivedAt: null,
        OR: packageIds.map((id) => ({ packageId: { equals: id, mode: 'insensitive' as const } })),
        AND: [businessId ? { OR: [{ scope: 'GLOBAL' as const }, { customerId: businessId }] } : { scope: 'GLOBAL' as const }],
      },
      include: { customer: { select: { name: true } } },
    });
  }

  /**
   * One page of the winget index, each row marked with the catalogs that
   * already hold it (global, and the business looked at) and the version
   * pinned there. A read, for anyone who can read the catalog.
   */
  private async wingetBrowse(actor: ActorContext, raw: Record<string, unknown>) {
    const p = parseBrowse(raw);
    if (!p.ok) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.message });
    const biz = await this.catalogBusiness(actor, raw.businessId);
    const [index, page] = await Promise.all([this.index.status(), this.index.browse(p.value)]);
    const live = await this.liveFor(page.rows.map((r) => r.packageId), biz?.id ?? null);
    const marks = catalogMarks(live.filter((e) => this.canRead(actor, e)), biz?.id ?? null);
    return {
      mode: 'browse' as const, query: p.value.q, sort: page.sort, ranked: page.ranked, publisher: p.value.publisher, letter: p.value.letter,
      page: page.page, pages: page.pages, pageSize: p.value.pageSize, total: page.total,
      results: page.rows.map((r) => ({ ...r, inCatalog: marks.get(r.packageId.toLowerCase()) ?? [] })),
      target: biz ? { businessId: biz.id, businessName: biz.name } : null,
      you: { canAddGlobal: actor.isPlatformAdmin, canAddBusiness: !!biz && this.canEdit(actor, { scope: 'BUSINESS', customerId: biz.id }) },
      index,
    };
  }

  /**
   * "Add N selected" from the browsable index: up to BULK_MAX_PACKAGES
   * packages into one catalog, in one request, with one fresh sign-in. Each
   * package goes through the one-click path (resolveWinget: manifest,
   * installer, detection; then wingetEntry: the write and its audit entry,
   * via 'bulk'), and the answer says per package what happened: added,
   * already there (in this catalog, or for a business in the global one),
   * or refused with the same code a single add would give.
   */
  async addManyFromWinget(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const n = (raw as { packages?: unknown } | null)?.packages;
    if (Array.isArray(n) && n.length > BULK_MAX_PACKAGES) throw new BadRequestException({ code: 'TOO_MANY_PACKAGES', message: `At most ${BULK_MAX_PACKAGES} packages in one request.` });
    const p = BulkFromWingetDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    let biz: { id: string; name: string } | null = null;
    if (d.scope === 'global') {
      if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin adds to the global catalog.' });
    } else {
      biz = await this.catalogBusiness(actor, d.businessId);
      if (!biz) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Name the customer whose catalog this is.' });
      if (!this.canEdit(actor, { scope: 'BUSINESS', customerId: biz.id })) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only this customer\'s Business Owner or a Platform Admin changes its software catalog.' });
    }
    // Once, before any manifest is read or anything is written.
    assertFresh(freshMethod, { action: 'software.catalog' });
    const customerId = biz?.id ?? null;
    const marks = catalogMarks(await this.liveFor(d.packages.map((x) => x.packageId), customerId), customerId);
    const results: BulkResult[] = new Array(d.packages.length);
    let next = 0;
    const worker = async () => {
      for (let i = next++; i < d.packages.length; i = next++) results[i] = await this.bulkOne(actor, customerId, d.packages[i], d.architecture, marks, freshMethod);
    };
    await Promise.all(Array.from({ length: Math.min(BULK_CONCURRENCY, d.packages.length) }, worker));
    const counts = { added: 0, updated: 0, already: 0, refused: 0 };
    for (const r of results) counts[r.status]++;
    return { target: biz ? { scope: 'business' as const, businessId: biz.id, businessName: biz.name } : { scope: 'global' as const }, results, counts };
  }

  private async bulkOne(actor: ActorContext, customerId: string | null, pkg: { packageId: string; version?: string }, arch: Arch, marks: Map<string, CatalogMark[]>, freshMethod: string | null): Promise<BulkResult> {
    const have = alreadyIn(marks.get(pkg.packageId.toLowerCase()), customerId);
    if (have) return { packageId: pkg.packageId, status: 'already', in: have.scope, entryId: have.entryId, version: have.version };
    try {
      const r = await this.resolveWinget(pkg.packageId, pkg.version, arch);
      const w = await this.wingetEntry(actor, customerId, r, freshMethod, 'bulk');
      return { packageId: r.packageId, status: bulkStatusOf(w.change), in: w.entry.scope === 'GLOBAL' ? 'global' : 'business', entryId: w.entry.id, version: w.entry.version };
    } catch (e) {
      // Not a refusal: say so for this row and carry on with the others (what was added stays added, and audited).
      if (!(e instanceof HttpException)) return { packageId: pkg.packageId, status: 'refused', code: 'FAILED', message: 'It could not be added. Try it on its own.' };
      const b = e.getResponse() as string | { code?: unknown; message?: unknown };
      const code = typeof b === 'object' && typeof b.code === 'string' ? b.code : e.getStatus() === 404 ? 'NOT_FOUND' : 'REFUSED';
      const message = typeof b === 'string' ? b : typeof b.message === 'string' ? b.message : e.message;
      return { packageId: pkg.packageId, status: 'refused', code, message: message.slice(0, 400) };
    }
  }

  /**
   * One click on a computer's Software tab: the package's catalog entry for
   * this computer's architecture (reused, or made from its manifest), then
   * the same one-computer install as Install on an entry. Every check the
   * install makes is made before anything is written.
   */
  async quickInstall(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const p = QuickInstallDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    // 0.186 (§176, R01): computers:view (the route's) from the grant on this computer; the request itself is evaluateAction's.
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    // 0.57 (§70): nothing is installed on or removed from an unassigned computer.
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const st = await this.availability(actor, ep, SOFTWARE_INSTALL);
    if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    await this.actions.assertDirectFresh(ep.customerId, freshMethod);
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { osArch: true } });
    const r = await this.resolveWinget(d.packageId, d.version, archOf(inv?.osArch));
    const w = await this.wingetEntry(actor, ep.customerId, r, freshMethod, 'one_click');
    const out = await this.single(actor, endpointId, w.entry.id, 'install', { reason: d.reason ?? `Install ${r.name} ${r.version} (one click from the winget catalog)`.slice(0, 400), windowHours: d.windowHours }, freshMethod);
    return { ...out, entry: { id: w.entry.id, change: w.change, packageId: r.packageId, version: r.version, name: r.name }, installer: r.installer };
  }

  // ── The curated application catalog (0.255, §257) ─────────────────────────

  /**
   * 0.301 (sw.curated-publisher-other-paths-old-agents): the agent checks a
   * curated package's Authenticode publisher however it was requested, but an
   * agent before PUBLISHER_CHECK_MIN_AGENT has no check and would install it
   * hash-pinned only. So an install of a package the curated catalog names
   * (by its winget id, as the agent matches it) is refused for such a device
   * on every path: the curated route, a catalog entry (single and build), a
   * ring request and an automation schedule. Null when it may go; the words
   * otherwise. An uninstall is never refused here. A malformed catalog names
   * nothing (the curated route itself refuses then).
   */
  publisherGateRefusal(packageId: string, operation: string, agentVersion: string | null): string | null {
    if (operation !== 'install') return null;
    const c = curatedCatalog();
    if (!c.ok) return null;
    const cur = c.catalog.entries.find((e) => e.wingetId.toLowerCase() === packageId.toLowerCase());
    if (!cur) return null;
    if (agentVersion && agentVersionCompare(agentVersion, PUBLISHER_CHECK_MIN_AGENT) >= 0) return null;
    return `This device's agent (${agentVersion ?? 'unknown version'}) is older than ${PUBLISHER_CHECK_MIN_AGENT} and cannot check ${cur.name}'s publisher. Let it update first.`;
  }

  private assertPublisherGate(packageId: string, operation: string, ep: { id: string; name: string; hostname: string | null; agentVersion: string | null }) {
    const why = this.publisherGateRefusal(packageId, operation, ep.agentVersion);
    if (why) throw new ConflictException({ code: 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK', message: `${ep.hostname ?? ep.name}: ${why}`, endpointId: ep.id });
  }

  private curatedOrThrow() {
    const c = curatedCatalog();
    if (!c.ok) throw new HttpException({ code: 'CURATED_CATALOG_INVALID', message: 'The curated application catalog this server shipped with is malformed, so none of it is offered.', errors: c.errors }, 503);
    return c.catalog;
  }

  /** The curated applications, each with its validation state in words. Read-only; the same for everyone. */
  async curatedList(actor: ActorContext) {
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'The software catalog needs the View devices permission.' });
    const c = this.curatedOrThrow();
    return { catalogVersion: c.catalogVersion, reviewedAt: c.reviewedAt, schema: c.schema, entries: c.entries.map(curatedView) };
  }

  /**
   * Install a curated application on one computer: exactly the one-click
   * path (quickInstall), with the entry's own detection rule and name. The
   * request names a catalog id, never a package id or URL. A version other
   * than the newest only where the entry says the vendor and winget keep
   * older ones (vendorRollback.supported). The computer then refuses the installer
   * unless its Authenticode signer is the entry's (the agent's own copy of
   * the list, publisher.go).
   */
  async curatedInstall(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const p = CuratedInstallDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    const c = this.curatedOrThrow();
    const cur = c.entries.find((e) => e.id === d.curatedId);
    if (!cur) throw new NotFoundException({ code: 'CURATED_NOT_FOUND', message: 'That application is not in the curated catalog.' });
    if (d.version && !cur.vendorRollback.supported) throw new ConflictException({ code: 'NO_VENDOR_ROLLBACK', message: `${cur.name} has no vendor rollback: ${cur.vendorRollback.reason}` });
    // 0.186 (§176, R01): computers:view (the route's) from the grant on this computer; the request itself is evaluateAction's.
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    // 0.57 (§70): nothing is installed on an unassigned computer.
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    // An agent before 0.255 has no publisher check and would install it hash-pinned only: refused, not installed unchecked.
    if (!ep.agentVersion || agentVersionCompare(ep.agentVersion, PUBLISHER_CHECK_MIN_AGENT) < 0) {
      throw new ConflictException({ code: 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK', message: `This device's agent (${ep.agentVersion ?? 'unknown version'}) is older than ${PUBLISHER_CHECK_MIN_AGENT} and cannot check ${cur.name}'s publisher. Let it update first.` });
    }
    const st = await this.availability(actor, ep, SOFTWARE_INSTALL);
    if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    await this.actions.assertDirectFresh(ep.customerId, freshMethod);
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { osArch: true } });
    const r = await this.resolveWinget(cur.wingetId, d.version, archOf(inv?.osArch), cur);
    const w = await this.wingetEntry(actor, ep.customerId, r, freshMethod, 'curated');
    const why = d.version ? `Install ${cur.name} ${r.version} (an older version, from the curated catalog)` : `Install ${cur.name} ${r.version} (from the curated catalog)`;
    const out = await this.single(actor, endpointId, w.entry.id, 'install', { reason: (d.reason ?? why).slice(0, 400), windowHours: d.windowHours }, freshMethod);
    return { ...out, curated: { id: cur.id, validation: cur.validation.state, signers: cur.authenticode.signers }, entry: { id: w.entry.id, change: w.change, packageId: r.packageId, version: r.version, name: r.name }, installer: r.installer };
  }

  /**
   * 0.264 (§267, pm.third-party-patching): update a curated application on
   * one computer to exactly `version` — the index's newest, which the caller
   * (ThirdPartyPatchingService) has checked against what the person saw and
   * against the customer's setting, deferrals and the device's state. The
   * same path as a curated install; nothing here approves or signs.
   */
  async curatedUpdate(
    actor: ActorContext, endpointId: string, cur: CuratedEntry, version: string,
    o: { reason: string | null; windowHours: number; freshMethod: string | null; standing?: boolean; schedule?: z.infer<typeof SingleDto>['schedule']; thirdParty?: TpPlanContext },
  ) {
    // 0.186 (§176, R01): computers:view (the route's) from the grant on this computer; the request itself is evaluateAction's.
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    // 0.57 (§70): nothing is installed on an unassigned computer.
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    // An agent before 0.255 has no publisher check and would install it hash-pinned only: refused, not installed unchecked.
    if (!ep.agentVersion || agentVersionCompare(ep.agentVersion, PUBLISHER_CHECK_MIN_AGENT) < 0) {
      throw new ConflictException({ code: 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK', message: `This device's agent (${ep.agentVersion ?? 'unknown version'}) is older than ${PUBLISHER_CHECK_MIN_AGENT} and cannot check ${cur.name}'s publisher. Let it update first.` });
    }
    const st = await this.availability(actor, ep, SOFTWARE_INSTALL);
    if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    // Direct mode signs at admission with no person: a standing (automatic) request has no fresh sign-in, so it is refused here (§58).
    // 0.317 (§328): except under a third-party policy, decided when the policy was approved or activated, as a Windows patch policy's ring.
    if (!o.thirdParty) await this.actions.assertDirectFresh(ep.customerId, o.freshMethod);
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { osArch: true } });
    const r = await this.resolveWinget(cur.wingetId, version, archOf(inv?.osArch), cur);
    const w = await this.wingetEntry(actor, ep.customerId, r, o.freshMethod, o.standing ? 'third_party_auto' : 'third_party', o.standing === true);
    const why = o.thirdParty
      ? `Update ${cur.name} to ${r.version} (third-party policy "${o.thirdParty.policyName}", ring ${o.thirdParty.ring}; version and hash from the signed curated version feed)`
      : `Update ${cur.name} to ${r.version} (third-party patching${o.standing ? ', requested automatically' : ''})`;
    const out = await this.single(actor, endpointId, w.entry.id, 'install', { reason: (o.reason ?? why).slice(0, 400), windowHours: o.windowHours, ...(o.schedule ? { schedule: o.schedule } : {}) }, o.freshMethod, o.thirdParty ? { thirdParty: o.thirdParty } : undefined);
    return { ...out, curated: { id: cur.id, validation: cur.validation.state, signers: cur.authenticode.signers }, entry: { id: w.entry.id, change: w.change, packageId: r.packageId, version: r.version, name: r.name }, installer: r.installer };
  }

  /**
   * 0.264 (§267): the newest version the server's winget index names for
   * each curated application, and when the index was read. The index stays
   * inside the software module (it is read here, never from outside it).
   */
  async curatedLatest(cat: CuratedEntry[]): Promise<Map<string, { version: string | null; indexAt: Date | null }>> {
    const st = await this.index.status();
    const rows = cat.length ? await this.prisma.wingetPackage.findMany({ where: { OR: cat.map((c) => ({ packageId: { equals: c.wingetId, mode: 'insensitive' as const } })) }, select: { packageId: true, latestVersion: true } }) : [];
    const byId = new Map(rows.map((r) => [r.packageId.toLowerCase(), r.latestVersion]));
    return new Map(cat.map((c) => [c.id, { version: byId.get(c.wingetId.toLowerCase()) ?? null, indexAt: st.refreshedAt ?? null }]));
  }

  /** 0.264 (§267): when the winget index was last read, and its last error, for the third-party view. */
  async indexStatus() { const st = await this.index.status(); return { refreshedAt: st.refreshedAt, lastError: st.lastError }; }

  /**
   * 0.317 (§328, pm.third-party-signed-policy): a curated version feed to
   * propose to the release owner, from this server's winget index and each
   * version's winget-pkgs manifest: the installer each device architecture
   * would get (the one-click rule), its SHA-256, the manifest's SHA-256 and the
   * catalog's detection rule. Only a proposal: nothing here is trusted by the
   * approval signer until the release owner checks it and signs it into the
   * update repository on the release machine (docs/update-signing.md), and
   * rem0te-release refuses anything outside the curated catalog. Reads only.
   */
  async curatedFeedProposal(sequence: number, now: Date, days: number) {
    const c = this.curatedOrThrow();
    const latest = await this.curatedLatest(c.entries);
    const apps: Record<string, unknown>[] = [];
    const skipped: { id: string; reason: string }[] = [];
    for (const cur of c.entries) {
      const v = latest.get(cur.id)?.version ?? null;
      if (!v || !SOFTWARE_VERSION_RE.test(v)) { skipped.push({ id: cur.id, reason: 'The winget index this server holds names no installable version.' }); continue; }
      let f;
      try { f = await fetchInstallerManifest(cur.wingetId, v); } catch (e) { skipped.push({ id: cur.id, reason: `The winget-pkgs manifest for ${v} could not be read: ${((e as HttpException).getResponse?.() as { message?: string } | undefined)?.message ?? (e as Error).message}`.slice(0, 300) }); continue; }
      const installers: { architecture: Arch; sha256: string; url?: string }[] = [];
      const versions = new Set<string>();
      for (const arch of ['x64', 'x86', 'arm64'] as Arch[]) {
        const sel = autoSelectInstaller(f.manifest, arch);
        if (!sel.ok || !sel.installer.installerSha256) continue;
        const det = curatedDetection(cur, sel.installer, v);
        if (!det) continue;
        versions.add(det.version);
        const url = sel.installer.installerUrl && /^https:\/\//.test(sel.installer.installerUrl) && sel.installer.installerUrl.length <= 500 ? sel.installer.installerUrl : undefined;
        installers.push({ architecture: arch, sha256: sel.installer.installerSha256.toLowerCase(), ...(url ? { url } : {}) });
      }
      if (!installers.length) { skipped.push({ id: cur.id, reason: `${v}'s manifest has no machine-scope installer this catalog's rule can verify.` }); continue; }
      if (versions.size !== 1) { skipped.push({ id: cur.id, reason: `${v}'s installers register different versions; the feed names one per application.` }); continue; }
      const d = cur.detection;
      apps.push({
        id: cur.id, wingetId: cur.wingetId, version: v, detectionVersion: [...versions][0], manifestSha256: f.sha256,
        detection: d.kind === 'display_name' ? { kind: d.kind, name: d.name, match: d.match } : { kind: d.kind, key: d.key },
        installers,
      });
    }
    const feed = {
      schema: 'rem0te-curated-versions/1', sequence, issuedAt: new Date(Math.floor(now.getTime() / 1000) * 1000).toISOString().replace('.000Z', 'Z'),
      expiresAt: new Date(Math.floor(now.getTime() / 1000) * 1000 + days * 86_400_000).toISOString().replace('.000Z', 'Z'), catalogVersion: c.catalogVersion, apps,
    };
    return { feed, skipped };
  }

  /** 0.264 (§267): the curated catalog for ThirdPartyPatchingService, refused whole when malformed. */
  curatedEntries(): CuratedEntry[] { return this.curatedOrThrow().entries; }

  /** 0.264 (§267): may this person change the customer's software catalog (its Business Owner in person, or a Platform Admin)? */
  mayEditBusinessCatalog(actor: ActorContext, customerId: string): boolean { return this.canEdit(actor, { scope: 'BUSINESS', customerId }); }

  // ── Removing an installed program (0.41) ──────────────────────────────────

  /**
   * Uninstall a program from this computer's installed-software inventory
   * that no catalog entry describes: windows.software.remove@1, naming the
   * uninstall key, its registry view and the DisplayName the inventory saw.
   * The computer reads the key again and refuses if it names anything else;
   * it runs only msiexec /x for an MSI product, the key's own silent
   * uninstall command or (0.42) a recognised silent form of its registered
   * uninstaller, and never an interactive one. RustDesk and Rem0te are
   * refused here and again on the computer.
   */
  async removeProgram(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const p = RemoveProgramDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = p.data;
    // 0.186 (§176, R01): computers:view (the route's) from the grant on this computer; the request itself is evaluateAction's.
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    // 0.57 (§70): nothing is installed on or removed from an unassigned computer.
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const st = await this.availability(actor, ep, SOFTWARE_REMOVE);
    if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { software: true } });
    const prog = installedOf(inv?.software).find((x) => x.key === d.key && x.view === d.view && x.name === d.displayName);
    if (!prog) throw new NotFoundException({ code: 'PROGRAM_NOT_IN_INVENTORY', message: 'This device\'s last inventory does not list that program under that key.' });
    const hint = removalHint(prog);
    if (hint.code === 'protected') throw new ConflictException({ code: 'PROTECTED_PROGRAM', message: hint.reason });
    if (!hint.possible) throw new ConflictException({ code: 'NO_SILENT_UNINSTALL', message: hint.reason });
    const job = await this.actions.createPlan(actor, {
      action: SOFTWARE_REMOVE, endpointIds: [endpointId], params: { key: d.key, view: d.view, displayName: d.displayName },
      reason: (d.reason ?? `Uninstall ${d.displayName}`).slice(0, 500), startsInMinutes: 0, windowHours: d.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor), method: hint.method };
  }

  // ── Deployments ───────────────────────────────────────────────────────────

  async createDeployment(actor: ActorContext, raw: unknown) {
    const p = CreateDeploymentDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const d = await this.build(actor, p.data, false);
    return this.detail(actor, d.id);
  }

  /**
   * Check and store a deployment. Every computer is checked as if requested
   * alone: scope, business, live access to high-risk requests, readiness,
   * not managed elsewhere, Windows.
   */
  private async build(actor: ActorContext, dto: z.infer<typeof CreateDeploymentDto>, single: boolean): Promise<SoftwareDeployment> {
    const all = dto.rings.flat();
    if (new Set(all).size !== all.length) throw new BadRequestException({ code: 'BAD_RINGS', message: 'A device can be in one ring only.' });
    if (dto.rings[0].length !== 1) throw new BadRequestException({ code: 'BAD_RINGS', message: 'Ring 0 is the canary: exactly one device.' });
    const e = await this.entry(actor, dto.entryId);
    if (e.archivedAt) throw new ConflictException({ code: 'ENTRY_ARCHIVED', message: 'This catalog entry is archived; it cannot be deployed.' });
    const action = ACTIONS[dto.operation];
    let business: string | null = null;
    for (const id of all) {
      // 0.186 (§176, R01): computers:view (the route's) from the grant on each computer; the request is evaluateAction's.
      await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
      const ep = await this.actions.endpointFor(id);
      // 0.57 (§70): no install or uninstall on an unassigned computer.
      if (ep) assertAssigned(ep);
      if (!ep || !ep.customerId || ep.status === 'ARCHIVED' || !(await this.acl.canReachEndpoint(actor, ep))) throw new NotFoundException('Computer not found');
      if (business && ep.customerId !== business) throw new BadRequestException({ code: 'BAD_TARGETS', message: 'A deployment names devices of one customer only.' });
      business = ep.customerId;
      if (e.scope === 'BUSINESS' && e.customerId !== ep.customerId) throw new NotFoundException('Catalog entry not found');
      // A later ring's computer only has to be ready when that ring is requested;
      // offline now is not a reason to refuse the deployment.
      const st = await this.availability(actor, ep, action, { online: single || id === dto.rings[0][0] ? undefined : false });
      if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: `${ep.hostname ?? ep.name}: ${st.reason}`, fix: st.fix, endpointId: id });
      // 0.301 (sw.curated-publisher-other-paths-old-agents): a curated package never reaches an agent with no publisher check.
      this.assertPublisherGate(e.packageId, dto.operation, ep);
    }
    const params = paramsOf(e);
    const display = {
      name: e.name.slice(0, 120), publisher: e.publisher?.slice(0, 120) ?? null, hashSource: e.hashSource === 'WINGET_PKGS' ? 'winget_pkgs' : 'admin_pasted',
      manifestSha256: e.manifestSha256, entryId: e.id, entryRevision: e.revision,
    };
    const first = (await this.actions.endpointFor(all[0]))!;
    const name = dto.name ?? `${dto.operation === 'install' ? 'Install' : 'Uninstall'} ${e.name} ${e.version}`.slice(0, 120);
    const d = await this.prisma.softwareDeployment.create({
      data: {
        tenantId: first.tenantId, customerId: business!, entryId: e.id, entryRevision: e.revision, operation: dto.operation,
        params: params as unknown as Prisma.InputJsonValue, display: display as Prisma.InputJsonValue, name,
        rings: dto.rings.map((r) => ({ endpointIds: r })) as unknown as Prisma.InputJsonValue,
        soakHours: dto.soakHours, failureThreshold: dto.failureThreshold, windowHours: dto.windowHours, single, createdById: actor.userId,
      },
    });
    await this.audit.log({
      tenantId: first.tenantId ?? undefined, customerId: business!, actorId: actor.userId, actorIp: actor.ip, action: 'SOFTWARE_DEPLOYMENT_CREATED', resource: 'software_deployment', resourceId: d.id,
      meta: { name, operation: dto.operation, entryId: e.id, entryRevision: e.revision, packageId: e.packageId, version: e.version, installerSha256: e.installerSha256, rings: dto.rings.map((r) => r.length), single, soakHours: dto.soakHours, failureThreshold: dto.failureThreshold },
    });
    return d;
  }

  private async scoped(actor: ActorContext, id: string): Promise<SoftwareDeployment> {
    const d = Id.safeParse(id).success ? await this.prisma.softwareDeployment.findUnique({ where: { id } }) : null;
    if (!d) throw new NotFoundException('Deployment not found');
    // 0.214 (§209): the record's own customer first. The per-computer loop below passes vacuously for a record that names no computer, so on its own it let any caller read one.
    if (!actor.isPlatformAdmin && actor.businessId !== d.customerId) throw new NotFoundException('Deployment not found');
    // Every computer in it must be visible: a deployment is not readable through one of its computers.
    // 0.186 (§176, R01): computers:view (the routes') from the grant on each computer it names.
    for (const r of d.rings as unknown as Ring[]) for (const e of r.endpointIds) await this.acl.assertEndpointInScope(actor, e, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Deployment not found'); });
    return d;
  }

  async listDeployments(actor: ActorContext, businessId?: string) {
    const scope = this.acl.resolveScope(actor, businessId);
    const rows = await this.prisma.softwareDeployment.findMany({ where: scope ? { customerId: scope } : {}, orderBy: { createdAt: 'desc' }, take: 50, select: { id: true } });
    const out = [];
    for (const r of rows) { try { out.push(await this.summary(actor, r.id)); } catch { /* not every computer is visible */ } }
    return out;
  }

  private async summary(actor: ActorContext, id: string) {
    const d = await this.scoped(actor, id);
    const jobs = await this.prisma.actionJob.findMany({ where: { softwareDeploymentId: d.id }, select: { ring: true, status: true }, orderBy: { createdAt: 'desc' } });
    return {
      id: d.id, name: d.name, operation: d.operation, status: d.status, pausedReason: d.pausedReason, single: d.single, businessId: d.customerId,
      entryId: d.entryId, display: d.display, rings: (d.rings as unknown as Ring[]).map((r) => r.endpointIds.length),
      lastRing: jobs[0]?.ring ?? null, lastRingStatus: jobs[0]?.status ?? null, createdAt: d.createdAt,
    };
  }

  private async ringJobs(d: SoftwareDeployment): Promise<Map<number, Job>> {
    const rows = await this.prisma.actionJob.findMany({ where: { softwareDeploymentId: d.id }, orderBy: { createdAt: 'asc' }, select: { id: true } });
    const out = new Map<number, Job>();
    for (const r of rows) { const j = await this.actions.load(r.id); out.set(j.ring!, j); }
    return out;
  }

  private async gateTargets(d: SoftwareDeployment, j: Job | undefined): Promise<SwGateTarget[]> {
    if (!j) return [];
    const rule = (d.params as unknown as SoftwareParams).detection;
    const invs = await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: j.targets.map((t) => t.endpointId) } }, select: { endpointId: true, software: true, collectedAt: true } });
    const byId = new Map(invs.map((i) => [i.endpointId, i]));
    return j.targets.map((t) => {
      const inv = byId.get(t.endpointId);
      const later = inv?.collectedAt && t.resultAt && inv.collectedAt > t.resultAt ? detectFromInventory(rule, programsOf(inv.software)) : null;
      return { endpointId: t.endpointId, status: t.status, reconciled: !!t.reconciledAt, resultAt: t.resultAt, result: t.result as SwGateTarget['result'], laterInventory: later };
    });
  }

  async detail(actor: ActorContext, id: string, now = new Date()) {
    let d = await this.scoped(actor, id);
    const rings = d.rings as unknown as Ring[];
    const jobs = await this.ringJobs(d);
    const all = rings.flatMap((r) => r.endpointIds);
    const names = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: all } }, select: { id: true, name: true, hostname: true } })).map((e) => [e.id, e.hostname ?? e.name]));
    const op = d.operation as 'install' | 'uninstall';
    const targets = new Map<number, SwGateTarget[]>();
    for (let i = 0; i < rings.length; i++) targets.set(i, await this.gateTargets(d, jobs.get(i)));
    const gates: SwGate[] = rings.map((_, i) => evaluateSoftwareGate({ ring: i, jobStatus: jobs.get(i)?.status ?? null, targets: targets.get(i)!, operation: op, failureThreshold: d.failureThreshold, soakHours: d.soakHours }, now));
    // A one-computer deployment is over once its plan has a final answer,
    // whatever it was: there is no later ring to hold back, and the plan's own
    // result says what happened. Not while it is unanswered or uncertain.
    const FINAL = ['passed', 'soaking', 'too_many_failures', 'canary_proved_nothing', 'canary_not_effective'];
    if (d.status === 'ACTIVE' && d.single && FINAL.includes(gates[0].reason)) {
      d = await this.prisma.softwareDeployment.update({ where: { id }, data: { status: 'COMPLETED' } });
      await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, action: 'SOFTWARE_DEPLOYMENT_UPDATED', resource: 'software_deployment', resourceId: id, meta: { status: 'COMPLETED', ring0: gates[0].reason } });
    } else if (d.status === 'ACTIVE') {
      const tripped = gates.findIndex((g, i) => g.reason === 'too_many_failures' && jobs.get(i)?.id !== d.resumedOverJobId);
      if (tripped >= 0) {
        d = await this.prisma.softwareDeployment.update({ where: { id }, data: { status: 'PAUSED', pausedReason: gates[tripped].detail } });
        await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, action: 'SOFTWARE_DEPLOYMENT_UPDATED', resource: 'software_deployment', resourceId: id, meta: { status: 'PAUSED', reason: gates[tripped].detail } });
      } else if (gates[rings.length - 1].ok || gates[rings.length - 1].reason === 'soaking') {
        d = await this.prisma.softwareDeployment.update({ where: { id }, data: { status: 'COMPLETED' } });
        await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, action: 'SOFTWARE_DEPLOYMENT_UPDATED', resource: 'software_deployment', resourceId: id, meta: { status: 'COMPLETED' } });
      }
    }
    const next = nextRing(d.status, d.pausedReason, jobs, gates, rings.length);
    const entry = d.entryId ? await this.prisma.softwareCatalogEntry.findUnique({ where: { id: d.entryId }, select: { revision: true, archivedAt: true } }) : null;
    return {
      id: d.id, name: d.name, operation: d.operation, businessId: d.customerId, status: d.status, pausedReason: d.pausedReason, single: d.single,
      soakHours: d.soakHours, failureThreshold: d.failureThreshold, windowHours: d.windowHours, createdById: d.createdById, createdAt: d.createdAt,
      params: d.params, display: d.display, entryId: d.entryId, entryRevision: d.entryRevision,
      entryState: !entry ? 'deleted' : entry.archivedAt ? 'archived' : entry.revision !== d.entryRevision ? 'changed' : 'current',
      next,
      rings: rings.map((r, i) => {
        const j = jobs.get(i);
        return {
          ring: i, canary: i === 0, gate: gates[i],
          job: j ? { id: j.id, status: j.status, statusReason: j.statusReason, approvalUrl: j.approvalUrl, outcome: j.outcome, window: { notBefore: j.notBefore, notAfter: j.notAfter }, digest: j.digest, direct: planDirect(j.plan), createdAt: j.createdAt } : null,
          computers: r.endpointIds.map((e) => {
            const t = j?.targets.find((x) => x.endpointId === e);
            const res = (t?.result ?? null) as { reason?: string; detail?: string; observed?: Record<string, string> } | null;
            return {
              endpointId: e, hostname: names.get(e) ?? null, inPlan: !!t, status: t?.status ?? null, statusReason: t?.statusReason ?? null, outcome: t?.outcome ?? null,
              detail: res?.detail ?? null, observed: res?.observed ?? null, reconciled: t?.reconciledAt ? t.reconcileNote : null,
            };
          }),
        };
      }),
    };
  }

  /**
   * Request one ring as one signed plan. The params are the deployment's,
   * as they were when it was made; if the catalog entry has since changed or
   * been archived, no further ring is requested.
   */
  async requestRing(actor: ActorContext, id: string, ring: number, raw: unknown, freshMethod?: string | null, internal?: { thirdParty?: TpPlanContext }) {
    const p = RequestRingDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const dto = p.data;
    if (dto.schedule && dto.startsInMinutes) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Give a schedule or startsInMinutes, not both.' });
    const d = await this.scoped(actor, id);
    const entry = d.entryId ? await this.prisma.softwareCatalogEntry.findUnique({ where: { id: d.entryId } }) : null;
    if (!entry || entry.archivedAt) throw new ConflictException({ code: 'ENTRY_ARCHIVED', message: 'Its catalog entry has been archived (or removed); no further ring is requested.' });
    if (entry.revision !== d.entryRevision) throw new ConflictException({ code: 'ENTRY_CHANGED', message: 'Its catalog entry has changed since this deployment was made. Make a new deployment from the current entry.' });
    const params = SoftwareParams.safeParse(d.params);
    if (!params.success) throw new ConflictException({ code: 'PARAMS_NOT_ALLOWED', message: 'This deployment\'s parameters are no longer valid.' });
    const detail = await this.detail(actor, id);
    if (detail.next.ring !== ring || !detail.next.canRequest) {
      throw new ConflictException({ code: 'RING_GATE', message: detail.next.ring === ring ? detail.next.why : `Ring ${ring} cannot be requested now. ${detail.next.why}` });
    }
    const members = (d.rings as unknown as Ring[])[ring].endpointIds;
    const excluded = new Map(dto.exclude.map((x) => [x.endpointId, x.why]));
    for (const e of excluded.keys()) if (!members.includes(e)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Only devices of this ring can be left out.' });
    if (ring === 0 && excluded.size) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'The canary cannot be left out; make a new deployment with another canary.' });
    const endpointIds = members.filter((e) => !excluded.has(e));
    if (!endpointIds.length) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Every device of this ring is left out.' });
    const action = ACTIONS[d.operation as 'install' | 'uninstall'];
    for (const e of endpointIds) {
      const ep = (await this.actions.endpointFor(e))!;
      const st = await this.availability(actor, ep, action);
      if (!st.possible) throw new ConflictException({ code: 'SOFTWARE_NOT_POSSIBLE', message: `${ep.hostname ?? ep.name}: ${st.reason}`, fix: st.fix, endpointId: e });
      // 0.301: checked again when each ring is requested (a later ring's device was not asked at build time to be ready).
      this.assertPublisherGate(params.data.packageId, d.operation, ep);
    }
    const job = await this.actions.createPlan(actor, {
      action, endpointIds, params: params.data,
      reason: `${d.name} — ${ring === 0 ? (d.single ? 'one computer' : 'canary') : `ring ${ring}`}: ${dto.reason}`.slice(0, 500),
      startsInMinutes: dto.startsInMinutes, windowHours: d.windowHours,
      // 0.58: a scheduled install. The plan's signed window opens at the scheduled time.
      ...(dto.schedule ? { window: scheduledPlanWindow(dto.schedule, d.windowHours, new Date(), d.operation === 'install' ? 'An install' : 'An uninstall') } : {}),
      display: {
        updates: [], deployment: { id: d.id, name: d.name.slice(0, 120), ring, rings: (d.rings as unknown as Ring[]).length },
        software: d.display as unknown as NonNullable<NonNullable<Parameters<ActionsService['createPlan']>[1]['display']>['software']>,
      },
      // 0.317 (§328): under a third-party policy: its window, display and signer route.
      ...(internal?.thirdParty ? thirdPartyPlanParts(internal.thirdParty, d) : {}),
      softwareDeployment: { id: d.id, ring },
      freshMethod,
    });
    await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'SOFTWARE_RING_REQUESTED', resource: 'software_deployment', resourceId: d.id, meta: { ring, jobId: job.id, computers: endpointIds.length, excluded: Object.fromEntries(excluded), operation: d.operation, packageId: params.data.packageId, version: params.data.version, scheduledFor: dto.schedule ? job.notBefore.toISOString() : null } });
    return { job: await this.actions.view(job, actor), deployment: await this.detail(actor, id) };
  }

  private mayManage(actor: ActorContext, d: SoftwareDeployment) {
    return actor.isPlatformAdmin || d.createdById === actor.userId || (!actor.technician && actor.businessId === d.customerId && this.acl.isBusinessOwner(actor));
  }

  async setStatus(actor: ActorContext, id: string, to: 'pause' | 'resume' | 'cancel', raw: unknown) {
    const dto = ReasonDto.safeParse(raw ?? {});
    if (!dto.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A reason of at least 3 characters is required.' });
    const d = await this.scoped(actor, id);
    if (!this.mayManage(actor, d)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only whoever created the deployment, a Business Owner of this customer or a Platform Admin can change it.' });
    const from = { pause: ['ACTIVE'], resume: ['PAUSED'], cancel: ['ACTIVE', 'PAUSED'] }[to];
    if (!from.includes(d.status)) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: `The deployment is ${d.status.toLowerCase()}.` });
    let resumedOverJobId = d.resumedOverJobId;
    if (to === 'resume') {
      const latest = await this.prisma.actionJob.findFirst({ where: { softwareDeploymentId: id }, orderBy: { createdAt: 'desc' }, select: { id: true } });
      resumedOverJobId = latest?.id ?? null;
    }
    if (to === 'cancel') {
      // What has not reached a computer is stopped; anything delivered runs to its own result.
      for (const j of await this.prisma.actionJob.findMany({ where: { softwareDeploymentId: id, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, select: { id: true } })) {
        await this.actions.cancel(actor, j.id).catch(() => undefined);
      }
    }
    const status = { pause: 'PAUSED', resume: 'ACTIVE', cancel: 'CANCELED' }[to] as SoftwareDeployment['status'];
    await this.prisma.softwareDeployment.update({ where: { id }, data: { status, resumedOverJobId, pausedReason: to === 'pause' ? dto.data.reason : to === 'resume' ? null : d.pausedReason } });
    await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'SOFTWARE_DEPLOYMENT_UPDATED', resource: 'software_deployment', resourceId: id, meta: { status, reason: dto.data.reason } });
    return this.detail(actor, id);
  }
}
