import { Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { KbHoldService } from '../kb-holds/kb-hold.service';
import { PolicyWindow, describePolicyWindow, nextOccurrences } from '../actions/patch-policy';
import { MANAGER_LABEL, Posture } from './posture';
import { PatchSeriesService } from './series.service';
import { effectiveCandidates, nextEligibleWindow } from './effective-policy';

/**
 * One device's effective patch policy (0.169, patch.effective-policy, §159):
 * which source won and why the others lost, the covering policy and its next
 * eligible window (blackouts taken out), the KB holds in force on it, and
 * whether another tool manages its updates. **Read-only**: computers:view,
 * the device in scope (assertEndpointInScope), and nothing written.
 */
@Injectable()
export class EffectivePatchPolicyService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly series: PatchSeriesService,
    private readonly kbHolds: KbHoldService,
  ) {}

  async forDevice(actor: ActorContext, endpointId: string, now = new Date()) {
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(endpointId)) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, patchPolicySeriesId: true } });
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const eff = await this.series.effective(actor, endpointId);
    const live = await this.prisma.patchPolicyComputer.findFirst({ where: { endpointId, live: true }, select: { policy: { select: { id: true, name: true, seriesId: true, status: true, document: true, expiresAt: true } } } });
    const named = ep.patchPolicySeriesId ? await this.prisma.patchPolicySeries.findFirst({ where: { id: ep.patchPolicySeriesId, customerId: ep.customerId }, select: { name: true, status: true } }) : null;
    const candidates = effectiveCandidates({
      mode: eff.setting.mode,
      named: named ? { name: named.name, active: named.status === 'active' } : null,
      handMade: live && !live.policy.seriesId && ['ACTIVE', 'AWAITING_APPROVAL'].includes(live.policy.status) ? { name: live.policy.name } : null,
      companyWide: eff.companyWide ? { name: eff.companyWide.name } : null,
      target: eff.effective.series && ['group', 'tag', 'site'].includes(eff.effective.series.scope) ? { name: eff.effective.series.name, scope: eff.effective.series.scope } : null,
    });

    // The covering policy's window, its next occurrences (the shared occurrence function), and blackouts taken out.
    const blackouts = await this.prisma.patchBlackout.findMany({
      where: { endedAt: null, endsAt: { gt: now }, OR: [{ customerId: null }, { customerId: ep.customerId }] },
      orderBy: { startsAt: 'asc' }, take: 50, select: { id: true, name: true, startsAt: true, endsAt: true, endedAt: true, customerId: true },
    });
    let window: PolicyWindow | null = null;
    let upcoming: { start: Date; end: Date }[] = [];
    if (live?.policy.status === 'ACTIVE' && eff.effective.state === 'covered') {
      const w = PolicyWindow.safeParse((live.policy.document as { window?: unknown } | null)?.window);
      if (w.success) { window = w.data; upcoming = nextOccurrences(now, w.data, 8, live.policy.expiresAt ?? undefined); }
    }
    const eligible = upcoming.length ? nextEligibleWindow(upcoming, blackouts, now) : null;

    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchPosture: true } });
    const p = Posture.safeParse(inv?.patchPosture);
    const managers = p.success ? p.data.managers.map((m) => MANAGER_LABEL[m]) : [];
    return {
      endpointId,
      decidedAt: now,
      state: eff.effective.state, why: eff.effective.why,
      source: candidates.find((c) => c.won)!,
      candidates,
      policy: eff.effective.policy, series: eff.effective.series,
      window: window ? { description: describePolicyWindow(window), timezone: window.timezone } : null,
      nextWindow: upcoming[0] ?? null,
      nextEligible: eligible,
      blackouts: blackouts.map((b) => ({ id: b.id, name: b.name, startsAt: b.startsAt, endsAt: b.endsAt, scope: b.customerId ? 'customer' : 'all', inForce: b.startsAt <= now })),
      kbHolds: await this.kbHolds.forDevice(endpointId, now),
      managedElsewhere: managers.length ? { managers, text: `Updates on this device are managed by ${managers.join(', ')}. Rem0te makes no update plan for it: deployments, patch policies and Install updates all leave it out, and its agent would refuse one.` } : null,
    };
  }
}
