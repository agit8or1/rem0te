import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { catalogEntry } from '../actions/catalog';
import { PatchPolicyService } from '../patching/policies.service';
import { AutomationService } from '../automation/automation.service';
import { TechniciansService } from '../technicians/technicians.service';
import { LinuxUpdatesService } from '../linux-updates/linux-updates.service';
import { hasBusinessCap, platformReviewer, viewOf } from '../script-library/access';
import { PENDING_KINDS, PENDING_ITEM_CAP, PENDING_COUNT_CAP, PENDING_DECIDED_ON, type PendingGroup, type PendingItem, type PendingKind } from './model';

/** An item as read, with who asked for it (0.165: the work queue's can-act rule); `by` never leaves this service through pending(). */
type Read = PendingItem & { by: string | null };

/**
 * The header's pending-approvals indicator (0.112, UX P0-4): what is waiting
 * for someone's approval that this person may see. **Read-only**: it approves,
 * proposes and changes nothing, and links only to the pages that already show
 * each thing. Signer approvals are made on the approval signer, never here.
 *
 * Every group is read through the rule of the page it links to, never a
 * wider one:
 *
 *   actions         computers:view; a plan is visible only if every computer
 *                   it names is (endpointVisibilityWhere), as the dashboard's
 *                   Pending approval tile and ActionsService.get.
 *   patch_policies  computers:view; each through PatchPolicyService's own
 *                   scoped() (the detail page's rule), as search does.
 *   schedules       computers:view; each through AutomationService's scoped().
 *                   Restart windows are not counted (their page is the
 *                   customer's).
 *   script_enable   a version proposed to the signer's allowlist, on a script
 *                   this person sees in full (script-library/access.ts viewOf).
 *   script_review   a version in review that this person may review (the
 *                   library's canReview rule), not one they wrote or edited;
 *                   0.206: and one approved without the independent review
 *                   it needs, until it is countersigned.
 *   technician_access  TechniciansService.pendingApprovals: the Business
 *                   Owner of the customer, or a Platform Admin.
 *   linux_packages  0.301 (pm.linux-pending-indicator): a Linux package
 *                   approval someone requested, on a device this person sees
 *                   (computers:view, endpointVisibilityWhere), still for the
 *                   package's current candidate, that this person may decide
 *                   (LinuxUpdatesService.mayApprove: the customer's approval
 *                   rules and patching:approve) and did not request.
 *
 * Bounded: at most PENDING_COUNT_CAP candidates a group (then `more`), and
 * PENDING_ITEM_CAP items returned. Not audited and not logged: reading a count
 * is not an event.
 */
@Injectable()
export class PendingApprovalsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly patchPolicies: PatchPolicyService,
    private readonly automation: AutomationService,
    private readonly technicians: TechniciansService,
    private readonly linux: LinuxUpdatesService,
  ) {}

  async pending(actor: ActorContext, now = new Date()): Promise<{ total: number; more: boolean; groups: PendingGroup[] }> {
    const results = await this.readAll(actor, now);
    const groups: PendingGroup[] = [];
    for (const { kind, r } of results) {
      if (!r || r.items.length === 0) continue;
      groups.push({ kind, count: r.items.length, more: r.more, items: r.items.slice(0, PENDING_ITEM_CAP).map(({ by: _by, ...i }) => i) });
    }
    return { total: groups.reduce((n, g) => n + g.count, 0), more: groups.some((g) => g.more), groups };
  }

  /**
   * 0.165 (§156, the work queue): every pending approval this person may see,
   * each read through the same rule as pending(), and marked with whether
   * this person can act on it. A signer-decided request (actions, patch
   * policies, schedules, a script enable) is approved on the signer by its
   * roster, which the portal does not know; in the console the step is to
   * follow it up or withdraw it, which is the requester's, the customer's
   * Business Owner's or a Platform Admin's (ActionsService, PatchingService
   * and AutomationService mayManage). A console-decided one (script review,
   * technician access) is already read only for someone who may decide it.
   */
  async forQueue(actor: ActorContext, now = new Date()): Promise<{ kind: PendingKind; decidedOn: 'signer' | 'console'; item: PendingItem; mayAct: boolean }[]> {
    const results = await this.readAll(actor, now);
    const manages = (i: Read) => actor.isPlatformAdmin || (!!i.by && i.by === actor.userId)
      || (!actor.technician && !actor.machine && this.acl.isBusinessOwner(actor) && !!i.business && i.business.id === actor.businessId);
    const out: { kind: PendingKind; decidedOn: 'signer' | 'console'; item: PendingItem; mayAct: boolean }[] = [];
    for (const { kind, r } of results) {
      for (const { by: _by, ...item } of r?.items ?? []) {
        const mayAct = PENDING_DECIDED_ON[kind] === 'console' ? true : manages({ ...item, by: _by });
        out.push({ kind, decidedOn: PENDING_DECIDED_ON[kind], item, mayAct });
      }
    }
    return out;
  }

  private async readAll(actor: ActorContext, now: Date) {
    const canDevices = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    const reads: Record<PendingKind, () => Promise<{ items: Read[]; more: boolean } | null>> = {
      actions: () => (canDevices ? this.actions(actor, now) : Promise.resolve(null)),
      patch_policies: () => (canDevices ? this.policies(actor) : Promise.resolve(null)),
      schedules: () => (canDevices ? this.schedules(actor) : Promise.resolve(null)),
      script_enable: () => this.scriptEnable(actor),
      script_review: () => this.scriptReview(actor),
      technician_access: () => this.technicianAccess(actor),
      linux_packages: () => (canDevices ? this.linuxPackages(actor) : Promise.resolve(null)),
    };
    return Promise.all(PENDING_KINDS.map(async (kind) => ({ kind, r: await reads[kind]() })));
  }

  private capped<T>(rows: T[]): { rows: T[]; more: boolean } {
    return { rows: rows.slice(0, PENDING_COUNT_CAP), more: rows.length > PENDING_COUNT_CAP };
  }

  private async actions(actor: ActorContext, now: Date) {
    const visible: Prisma.EndpointWhereInput = { AND: [this.acl.endpointVisibilityWhere(actor, null), { status: 'ACTIVE' }] };
    const rows = await this.prisma.actionJob.findMany({
      where: { AND: [{ targets: { some: {} } }, { targets: { every: { endpoint: visible } } }, { status: 'AWAITING_APPROVAL', notAfter: { gt: now } }] },
      select: {
        id: true, actionId: true, actionVersion: true, createdAt: true, deploymentId: true, endpointId: true, requestedById: true,
        customer: { select: { id: true, name: true } }, _count: { select: { targets: true } },
      },
      orderBy: { createdAt: 'asc' }, take: PENDING_COUNT_CAP + 1,
    });
    const c = this.capped(rows);
    return {
      more: c.more,
      items: c.rows.map((j) => ({
        id: j.id,
        title: catalogEntry(j.actionId, j.actionVersion)?.title ?? j.actionId,
        detail: j._count.targets === 1 ? null : `${j._count.targets} devices`,
        business: j.customer,
        since: j.createdAt.toISOString(),
        href: j.deploymentId ? `/patching/${j.deploymentId}` : `/endpoints/${j.endpointId}?tab=actions`,
        by: j.requestedById,
      })),
    };
  }

  private async policies(actor: ActorContext) {
    const rows = await this.patchPolicies.findVisibleAwaiting(actor, PENDING_COUNT_CAP);
    const c = this.capped(rows);
    return {
      more: c.more,
      items: c.rows.map((p) => ({
        id: p.id, title: p.name, detail: null, business: { id: p.businessId, name: p.businessName }, since: p.createdAt.toISOString(),
        href: `/patching/policies/${p.id}`, by: p.createdById,
      })),
    };
  }

  private async schedules(actor: ActorContext) {
    const rows = await this.automation.findVisibleAwaiting(actor, PENDING_COUNT_CAP);
    const c = this.capped(rows);
    return {
      more: c.more,
      items: c.rows.map((p) => ({
        id: p.id, title: p.name, detail: null, business: { id: p.businessId, name: p.businessName }, since: p.createdAt.toISOString(),
        href: `/automation/schedules/${p.id}`, by: p.createdById,
      })),
    };
  }

  /** Candidates are global scripts and the person's own customer's; viewOf decides each. */
  private scriptCandidates(actor: ActorContext): Prisma.ScriptWhereInput {
    return actor.isPlatformAdmin ? {} : { OR: [{ scope: 'GLOBAL' }, ...(actor.businessId ? [{ customerId: actor.businessId }] : [])] };
  }

  private async scriptEnable(actor: ActorContext) {
    const rows = await this.prisma.scriptAllowlistEntry.findMany({
      where: { status: 'AWAITING_APPROVAL', revokedAt: null, scriptVersion: { script: this.scriptCandidates(actor) } },
      select: {
        id: true, createdAt: true,
        scriptVersion: { select: { version: true, script: { select: { id: true, name: true, scope: true, customerId: true, customer: { select: { id: true, name: true } } } } } },
      },
      orderBy: { createdAt: 'asc' }, take: 200,
    });
    const seen = rows.filter((r) => viewOf(actor, r.scriptVersion.script) === 'full');
    const c = this.capped(seen);
    return {
      more: c.more,
      items: c.rows.map((r) => {
        const s = r.scriptVersion.script;
        return {
          id: r.id, title: s.name, detail: `version ${r.scriptVersion.version}${s.scope === 'GLOBAL' ? ' · master catalog' : ''}`, business: s.customer ?? null, since: r.createdAt.toISOString(),
          href: `/automation/scripts/${s.id}`, by: null,
        };
      }),
    };
  }

  /** The library's canReview (script-library.service.ts), less versions the person wrote or edited. */
  private mayReview(actor: ActorContext, s: { scope: string; customerId: string | null }) {
    if (s.scope === 'GLOBAL') return platformReviewer(actor);
    return actor.isPlatformAdmin || (!!actor.businessId && s.customerId === actor.businessId && hasBusinessCap(actor, CAP.SCRIPTS_REVIEW));
  }

  private async scriptReview(actor: ActorContext) {
    const rows = await this.prisma.scriptVersion.findMany({
      where: {
        // 0.206 (§200): and a version approved, before 0.206, without the
        // independent review it needs (automatically or self-reviewed), until
        // someone countersigns it. Neither is ever shown to a contributor.
        OR: [{ status: 'IN_REVIEW' }, { status: 'APPROVED', reviewRequired: true, OR: [{ autoApproved: true }, { selfReviewed: true }], countersign: null }],
        NOT: { contributorIds: { has: actor.userId } }, script: { ...this.scriptCandidates(actor), deletedAt: null },
      },
      select: {
        id: true, version: true, submittedAt: true, createdAt: true, status: true, reviewRequired: true,
        script: { select: { id: true, name: true, scope: true, customerId: true, customer: { select: { id: true, name: true } } } },
      },
      orderBy: { createdAt: 'asc' }, take: 200,
    });
    const seen = rows.filter((v) => viewOf(actor, v.script) === 'full' && this.mayReview(actor, v.script));
    const c = this.capped(seen);
    return {
      more: c.more,
      items: c.rows.map((v) => ({
        id: v.id, title: v.script.name, business: v.script.customer ?? null,
        detail: `version ${v.version}${v.script.scope === 'GLOBAL' ? ' · master catalog' : ''}${v.status === 'APPROVED' ? ' · approved automatically, not independently reviewed' : v.reviewRequired ? ' · waiting for a second person' : ''}`,
        since: (v.submittedAt ?? v.createdAt).toISOString(), href: `/automation/scripts/${v.script.id}`, by: null,
      })),
    };
  }

  /**
   * Requested Linux package approvals this person may decide. A request whose
   * version is no longer the package's candidate is not waiting for anyone
   * (decideUpdate treats it as superseded), so it is not counted.
   */
  private async linuxPackages(actor: ActorContext) {
    if (actor.machine) return null;
    const rows = await this.prisma.linuxPackageApproval.findMany({
      where: {
        status: 'requested', NOT: { requestedById: actor.userId },
        endpoint: { AND: [this.acl.endpointVisibilityWhere(actor, null), { status: { not: 'ARCHIVED' } }] },
      },
      select: {
        id: true, customerId: true, endpointId: true, name: true, arch: true, version: true, kind: true, requestedAt: true, createdAt: true, requestedById: true,
        endpoint: { select: { name: true, hostname: true, customer: { select: { id: true, name: true } } } },
      },
      orderBy: { createdAt: 'asc' }, take: 200,
    });
    if (!rows.length) return { items: [], more: false };
    const current = await this.prisma.linuxPackageUpdate.findMany({
      where: { endpointId: { in: [...new Set(rows.map((r) => r.endpointId))] }, source: 'worker_signed' },
      select: { endpointId: true, name: true, arch: true, candidate: true, customerId: true },
    });
    const cand = new Set(current.map((p) => `${p.endpointId}\u0000${p.name}\u0000${p.arch}\u0000${p.candidate}\u0000${p.customerId}`));
    const may = new Map<string, boolean>();
    const seen: typeof rows = [];
    for (const r of rows) {
      if (!cand.has(`${r.endpointId}\u0000${r.name}\u0000${r.arch}\u0000${r.version}\u0000${r.customerId}`)) continue;
      if (!may.has(r.customerId)) may.set(r.customerId, await this.linux.mayApprove(actor, r.customerId));
      if (may.get(r.customerId)) seen.push(r);
    }
    const c = this.capped(seen);
    return {
      more: c.more,
      items: c.rows.map((r) => ({
        id: r.id, title: `${r.name} ${r.version}`, detail: `${r.endpoint.hostname ?? r.endpoint.name}${r.kind === 'kernel' ? ' · kernel' : ''}`,
        business: r.endpoint.customer ?? null, since: (r.requestedAt ?? r.createdAt).toISOString(),
        href: `/patching/linux?businessId=${encodeURIComponent(r.customerId)}`, by: r.requestedById,
      })),
    };
  }

  private async technicianAccess(actor: ActorContext) {
    const rows = await this.technicians.pendingApprovals(actor);
    const c = this.capped(rows);
    return {
      more: c.more,
      items: c.rows.map((a) => {
        const who = a.user ? ([a.user.firstName, a.user.lastName].filter(Boolean).join(' ') || a.user.email) : a.group ? `group ${a.group.name}` : 'a technician';
        return { id: a.id, title: who, detail: null, business: a.customer, since: a.createdAt.toISOString(), href: '/technician-approvals', by: null };
      }),
    };
  }
}
