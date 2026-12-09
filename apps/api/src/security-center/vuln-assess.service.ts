import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { CVE_RE, deviceExposure, type DeviceExposure } from './vulnerabilities';
import { buildExposure, cleanBuild, type BuildExposure } from './vuln-msrc';
import { vulnFingerprint, type KevStatus, type VulnEvidence, type VulnSource } from './vuln-exceptions';
import { VulnFeedService, type FeedView } from './feeds/vuln-feed.service';

/** Every field a vulnerability read needs of one computer. Reads only. */
export const VULN_DEVICE_SELECT = {
  id: true, name: true, hostname: true, platform: true, agentVersion: true, tenantId: true, customerId: true,
  customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } },
  inventory: { select: { pendingUpdates: true, updatesCheckedAt: true, osCaption: true, osBuild: true, osRevision: true, collectedAt: true } },
} satisfies Prisma.EndpointSelect;
export type VulnDeviceRow = Prisma.EndpointGetPayload<{ select: typeof VULN_DEVICE_SELECT }>;

export interface Assessed {
  d: VulnDeviceRow;
  /** Windows Update's exposure (vulnerabilities.ts), unchanged by anything else. */
  x: DeviceExposure;
  /** The build match (vuln-msrc.ts), counted apart. */
  b: BuildExposure;
}

/**
 * One place that turns stored rows into a computer's vulnerability state
 * (0.143, §135): Windows Update's exposure (deviceExposure, 0.125) and the
 * build match (buildExposure), each from its own pure module, side by side.
 * The build match never changes the scan's state. Reads only.
 */
@Injectable()
export class VulnAssessService {
  constructor(private readonly prisma: PrismaService, private readonly feeds: VulnFeedService) {}

  /** Windows Update's exposure and the build match for each computer, now. */
  async assess(devices: readonly VulnDeviceRow[], views: readonly FeedView[], now: number): Promise<Assessed[]> {
    const msrc = views.find((v) => v.feed === 'msrc');
    const builds = [...new Set(devices.map((d) => cleanBuild(d.inventory?.osBuild)).filter((b): b is string => !!b))];
    const rows = await this.feeds.msrcRowsFor(builds, views);
    return devices.map((d) => {
      const x = deviceExposure({
        platform: d.platform, agentVersion: d.agentVersion,
        scannedAt: d.inventory?.updatesCheckedAt?.getTime() ?? null,
        pendingUpdates: d.inventory?.pendingUpdates ?? null,
      }, now);
      const build = cleanBuild(d.inventory?.osBuild);
      const b = buildExposure({
        platform: d.platform, agentVersion: d.agentVersion, osCaption: d.inventory?.osCaption ?? null,
        osBuild: d.inventory?.osBuild ?? null, osRevision: d.inventory?.osRevision ?? null,
        inventoryAt: d.inventory?.collectedAt?.getTime() ?? null,
      }, build ? rows.get(build) ?? [] : [], msrc?.enabled ? msrc.state : 'off', now);
      return { d, x, b };
    });
  }

  /**
   * Each CVE's KEV status now: listed or not listed only while the KEV feed
   * is on and fresh; otherwise unknown (never "not listed").
   */
  async kevStatus(cves: readonly string[], views: readonly FeedView[]): Promise<Map<string, KevStatus>> {
    const kev = views.find((v) => v.feed === 'kev');
    const ids = [...new Set(cves.filter((c) => CVE_RE.test(c)))];
    const out = new Map<string, KevStatus>();
    if (!kev?.enabled || kev.state !== 'fresh') { for (const c of ids) out.set(c, 'unknown'); return out; }
    const listed = new Set(ids.length ? (await this.prisma.vulnKev.findMany({ where: { cveId: { in: ids } }, select: { cveId: true } })).map((r) => r.cveId) : []);
    for (const c of ids) out.set(c, listed.has(c) ? 'listed' : 'not_listed');
    return out;
  }
}

/**
 * One computer's decided evidence for one CVE from one source: its
 * fingerprint when the source names it now; 'absent' when the source is
 * decided (a fresh scan, a covered build) and no longer names it; null when
 * nothing is decided (unknown, stale, the feed off, not Windows).
 */
export function evidenceOf(a: Assessed, cve: string, source: VulnSource, groupIds: readonly string[]): VulnEvidence | 'absent' | null {
  const base = { endpointId: a.d.id, customerId: a.d.customerId ?? '', cveId: cve, source, groupIds };
  if (source === 'windows_update') {
    if (a.x.state === 'none_reported') return 'absent';
    if (a.x.state !== 'exposed') return null;
    const hit = a.x.cves.find((c) => c.cve === cve);
    return hit ? { ...base, fingerprint: vulnFingerprint(cve, source, hit.updates.map((u) => u.kb)) } : 'absent';
  }
  if (a.b.state === 'no_match') return 'absent';
  if (a.b.state !== 'matched') return null;
  const hit = a.b.cves.find((c) => c.cve === cve);
  return hit ? { ...base, fingerprint: vulnFingerprint(cve, source, [hit.kb]) } : 'absent';
}

/** Every current exposure of a computer, by source: the decided Windows Update CVEs and the build-matched CVEs. */
export function exposuresOf(a: Assessed): { cve: string; source: VulnSource }[] {
  const out: { cve: string; source: VulnSource }[] = [];
  if (a.x.state === 'exposed') for (const c of a.x.cves) out.push({ cve: c.cve, source: 'windows_update' });
  if (a.b.state === 'matched') for (const c of a.b.cves) out.push({ cve: c.cve, source: 'build_match' });
  return out;
}
