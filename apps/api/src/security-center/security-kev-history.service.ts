import { Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { deviceExposure, feedState, type FeedState } from './vulnerabilities';
import { kevHold, type KevCause, type KevHold } from './kev-exposure';
import { utcDay } from './scores';

const DAY_MS = 86_400_000;
/** KEV exposure changes shown on the Security tab: the last this many days... */
export const KEV_HISTORY_DAYS = 90;
/** ...at most this many, newest first; and at most this many open exposures. */
export const KEV_HISTORY_MAX = 100;

/** Why nothing is being recorded for this device right now: kev-exposure.ts's holds, or a computer in the unassigned pool. */
export type KevRecording = KevHold | 'unassigned' | null;

/**
 * A computer's KEV exposure history (0.137, sec.kev-exposure-history-view,
 * §129; docs/vulnerabilities.md): the SecurityKevExposureChange rows
 * SecurityKevExposureService recorded (0.136), for the device's Security tab.
 * Read-only: it writes nothing, and the rows are written only by that
 * service.
 *
 * The same scope and visibility rule as the device's vulnerabilities route
 * (SecurityVulnerabilitiesService.forDevice): computers:view,
 * assertEndpointInScope, then endpointVisibilityWhere AND the id. The last
 * KEV_HISTORY_DAYS days, newest first, at most KEV_HISTORY_MAX rows (`more`
 * says older ones in the window were left out).
 *
 * **Absence is never "not exposed".** The answer says whether exposure is
 * being recorded for this device right now, and when it is not, why
 * (`recording`: the KEV feed off or not fresh, the device not assessed, its
 * exposure unknown, or the computer unassigned). The open exposures are as
 * last recorded, and while recording is held they may be out of date; the
 * console says so in words. It reads the KEV feed's setting, never the
 * catalogue.
 */
@Injectable()
export class SecurityKevHistoryService {
  constructor(private readonly prisma: PrismaService, private readonly acl: AccessControlService) {}

  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] },
      select: { id: true, tenantId: true, customerId: true, platform: true, agentVersion: true, inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } } },
    });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const setting = await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } });
    const feed: FeedState = setting ? feedState({ enabled: setting.enabled, lastSuccessAt: setting.lastSuccessAt?.getTime() ?? null }, now) : 'off';
    const exposure = deviceExposure({ platform: ep.platform, agentVersion: ep.agentVersion, scannedAt: ep.inventory?.updatesCheckedAt?.getTime() ?? null, pendingUpdates: ep.inventory?.pendingUpdates ?? null }, now);
    const recording: KevRecording = !ep.tenantId || !ep.customerId ? 'unassigned' : kevHold(feed, exposure);

    const from = new Date(utcDay(now) - (KEV_HISTORY_DAYS - 1) * DAY_MS);
    const [rows, newest] = await Promise.all([
      this.prisma.securityKevExposureChange.findMany({
        where: { endpointId, at: { gte: from } },
        orderBy: [{ at: 'desc' }, { id: 'desc' }], take: KEV_HISTORY_MAX + 1,
        select: { cveId: true, exposed: true, cause: true, scannedAt: true, kevDateAdded: true, kevDueDate: true, ransomware: true, at: true },
      }),
      // The newest row of each CVE's chain, over the whole history: an open one is an exposure as last recorded.
      this.prisma.securityKevExposureChange.findMany({
        where: { endpointId },
        orderBy: [{ cveId: 'asc' }, { at: 'desc' }, { id: 'desc' }], distinct: ['cveId'],
        select: { cveId: true, exposed: true, at: true },
      }),
    ]);
    const open = newest.filter((r) => r.exposed).sort((a, b) => b.at.getTime() - a.at.getTime() || a.cveId.localeCompare(b.cveId));
    const ymd = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : null);
    return {
      days: KEV_HISTORY_DAYS, max: KEV_HISTORY_MAX, from: from.toISOString(), more: rows.length > KEV_HISTORY_MAX,
      recording, feed, exposureState: exposure.state, exposureReason: exposure.reason,
      open: { count: open.length, more: open.length > KEV_HISTORY_MAX, cves: open.slice(0, KEV_HISTORY_MAX).map((r) => ({ cveId: r.cveId, since: r.at.toISOString() })) },
      changes: rows.slice(0, KEV_HISTORY_MAX).map((r) => ({
        cveId: r.cveId, exposed: r.exposed, cause: r.cause as KevCause, scannedAt: r.scannedAt.toISOString(),
        kevDateAdded: ymd(r.kevDateAdded), kevDueDate: ymd(r.kevDueDate), ransomware: r.ransomware, at: r.at.toISOString(),
      })),
    };
  }
}
