import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { catalogEntry } from '../actions/catalog';
import { PatchPolicyService } from '../patching/policies.service';
import { AutomationService } from '../automation/automation.service';
import { TechniciansService } from '../technicians/technicians.service';
import { hasBusinessCap, platformReviewer, viewOf } from '../script-library/access';
import { PENDING_KINDS, PENDING_ITEM_CAP, PENDING_COUNT_CAP, type PendingGroup, type PendingItem, type PendingKind } from './model';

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
 *                   library's canReview rule), not one they wrote or edited.
 *   technician_access  TechniciansService.pendingApprovals: the Business
 *                   Owner of the customer, or a Platform Admin.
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
  ) {}

  async pending(actor: ActorContext, now = new Date()): Promise<{ total: number; more: boolean; groups: PendingGroup[] }> {
    const canDevices = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    const reads: Record<PendingKind, () => Promise<{ items: PendingItem[]; more: boolean } | null>> = {
      actions: () => (canDevices ? this.actions(actor, now) : Promise.resolve(null)),
      patch_policies: () => (canDevices ? this.policies(actor) : Promise.resolve(null)),
      schedules: () => (canDevices ? this.schedules(actor) : Promise.resolve(null)),
      script_enable: () => this.scriptEnable(actor),
      script_review: () => this.scriptReview(actor),
      technician_access: () => this.technicianAccess(actor),
    };
    const results = await Promise.all(PENDING_KINDS.map(async (kind) => ({ kind, r: await reads[kind]() })));
    const groups: PendingGroup[] = [];
    for (const { kind, r } of results) {
      if (!r || r.items.length === 0) continue;
      groups.push({ kind, count: r.items.length, more: r.more, items: r.items.slice(0, PENDING_ITEM_CAP) });
    }
    return { total: groups.reduce((n, g) => n + g.count, 0), more: groups.some((g) => g.more), groups };
  }

  private capped<T>(rows: T[]): { rows: T[]; more: boolean } {
    return { rows: rows.slice(0, PENDING_COUNT_CAP), more: rows.length > PENDING_COUNT_CAP };
  }

  private async actions(actor: ActorContext, now: Date) {
    const visible: Prisma.EndpointWhereInput = { AND: [this.acl.endpointVisibilityWhere(actor, null), { status: 'ACTIVE' }] };
    const rows = await this.prisma.actionJob.findMany({
      where: { AND: [{ targets: { some: {} } }, { targets: { every: { endpoint: visible } } }, { status: 'AWAITING_APPROVAL', notAfter: { gt: now } }] },
      select: {
        id: true, actionId: true, actionVersion: true, createdAt: true, deploymentId: true, endpointId: true,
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
        href: `/patching/policies/${p.id}`,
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
        href: `/automation/schedules/${p.id}`,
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
          href: `/automation/scripts/${s.id}`,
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
      where: { status: 'IN_REVIEW', NOT: { contributorIds: { has: actor.userId } }, script: this.scriptCandidates(actor) },
      select: {
        id: true, version: true, submittedAt: true, createdAt: true,
        script: { select: { id: true, name: true, scope: true, customerId: true, customer: { select: { id: true, name: true } } } },
      },
      orderBy: { createdAt: 'asc' }, take: 200,
    });
    const seen = rows.filter((v) => viewOf(actor, v.script) === 'full' && this.mayReview(actor, v.script));
    const c = this.capped(seen);
    return {
      more: c.more,
      items: c.rows.map((v) => ({
        id: v.id, title: v.script.name, detail: `version ${v.version}${v.script.scope === 'GLOBAL' ? ' · master catalog' : ''}`, business: v.script.customer ?? null,
        since: (v.submittedAt ?? v.createdAt).toISOString(), href: `/automation/scripts/${v.script.id}`,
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
        return { id: a.id, title: who, detail: null, business: a.customer, since: a.createdAt.toISOString(), href: '/technician-approvals' };
      }),
    };
  }
}
