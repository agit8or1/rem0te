import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { SecurityFindingsService } from '../security-center/security-findings.service';
import { BackupsService } from '../backups/backups.service';
import { ControlsStore } from '../security-controls/controls.store';
import { assetState } from '../backups/state';
import { Posture } from '../patching/posture';
import { STALE_AFTER_MS } from '../patching/summary';
import { UPDATE_CLASS_GUID } from '../monitoring/engine';
import { activePause, KINDS } from '../containment/pause';
import { backupSummary, protectionSummary } from './protection';
import { classSuggestionFor } from './class-facts';
import { p24DeviceClassOf } from '../endpoints/device-class';

const SECURITY_CLASSES = new Set(Object.values(UPDATE_CLASS_GUID));

/**
 * 0.286 (§293): three read models of one device, for its page and for the
 * proposals that would carry them to ClientSt0r (P33, P24). All three read
 * only, as the reader: computers:view, then assertEndpointInScope and
 * endpointVisibilityWhere AND the id, exactly as the Security tab and the
 * remote-health card read. Nothing here is sent anywhere.
 *
 *   protection(…)   the backup verdict (backups:view, BackupsService.assetWhere
 *                   as the reader; without it the group is null and says why)
 *                   and the protection summary (SecurityFindingsService.forDevice).
 *   networkFacts(…) EndpointNetworkFact rows (dm.network-facts).
 *   classSuggestion(…) the device class its reports point to, offered only
 *                   under offeredSuggestion's rules; applying it is a Platform
 *                   Admin's PolicyAdminService.acceptDeviceClassSuggestion.
 */
@Injectable()
export class DeviceFeedsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly findings: SecurityFindingsService,
    private readonly backups: BackupsService,
    private readonly controls: ControlsStore,
  ) {}

  private async visible(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] },
      select: { id: true, customerId: true, platform: true, deviceClass: true },
    });
    if (!ep) throw new NotFoundException('Computer not found');
    return ep;
  }

  async protection(actor: ActorContext, endpointId: string, now = new Date()) {
    const ep = await this.visible(actor, endpointId);
    const sec = await this.findings.forDevice(actor, ep.id);
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId: ep.id }, select: { patchPosture: true, patchScannedAt: true } });
    const scan = Posture.safeParse(inv?.patchPosture);
    const scanAt = scan.success ? (inv?.patchScannedAt ?? new Date(scan.data.scannedAt)) : null;
    const fresh = scan.success && !scan.data.error && scanAt !== null && now.getTime() - scanAt.getTime() <= STALE_AFTER_MS;
    const missing = fresh && scan.success ? scan.data.updates.filter((u) => SECURITY_CLASSES.has(u.classification) && !u.browseOnly).length : null;
    const paused: string[] = [];
    let scope: string | null = null;
    for (const k of KINDS) {
      const p = await activePause(this.prisma, k, ep.customerId);
      if (p) { paused.push(k); scope = scope === 'global' ? scope : p.scope.toLowerCase(); }
    }
    const protection = protectionSummary({
      findings: sec.findings.map((f) => ({ controlId: f.controlId, status: f.status, checkedAt: f.stored?.checkedAt ?? null, provider: f.provider })),
      thirdPartyAv: sec.antivirusProducts.protectedBy,
      missingSecurityUpdates: missing, patchScanAt: scanAt,
      containment: { kinds: paused, scope },
    });
    return {
      endpoint_id: ep.id,
      generated_at: now.toISOString(),
      assessed: sec.supported,
      protection,
      ...(await this.backupGroup(actor, ep, now)),
      notes: {
        protection: 'From the Security & Compliance Center\'s findings as read now: a stale finding is unknown, and unknown is never pass.',
        backup: 'A successful backup is not a verified restore. "restore" is verified only by a restore drill that passed, was not simulated and validated something.',
      },
    };
  }

  private async backupGroup(actor: ActorContext, ep: { id: string; customerId: string | null }, now: Date) {
    let where;
    try { where = this.backups.assetWhere(actor, ep.customerId); } catch (e) {
      if (e instanceof ForbiddenException) return { backup: null, backup_hidden: 'Seeing backups needs the backups:view permission.' };
      throw e;
    }
    const assets = await this.prisma.backupProtectedAsset.findMany({
      where: { AND: [where, { endpointId: ep.id }] }, take: 20, orderBy: { id: 'asc' },
      include: {
        objective: true, connection: { select: { kind: true, lastSyncAt: true } },
        jobs: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 20 },
        recoveryPoints: { orderBy: [{ pointAt: 'desc' }, { id: 'asc' }], take: 20 },
        drills: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 10 },
      },
    });
    const biz = ep.customerId ? await this.prisma.backupObjective.findFirst({ where: { customerId: ep.customerId, assetId: null } }) : null;
    return {
      backup: backupSummary(assets.map((x) => ({
        state: assetState({ firstSeenAt: x.firstSeenAt, jobs: x.jobs, points: x.recoveryPoints, drills: x.drills, objective: x.objective, businessObjective: biz }, now),
        providerKind: x.connection.kind, providerLastSyncAt: x.connection.lastSyncAt,
      }))),
      backup_hidden: null,
    };
  }

  async networkFacts(actor: ActorContext, endpointId: string) {
    const ep = await this.visible(actor, endpointId);
    const rows = await this.prisma.endpointNetworkFact.findMany({ where: { endpointId: ep.id }, orderBy: [{ adapterName: 'asc' }, { id: 'asc' }] });
    return {
      facts: rows.map((r) => ({
        id: r.id, adapterName: r.adapterName, mac: r.mac, ipv4: r.ipv4, prefixLength: r.prefixLength, subnet: r.subnet, gateway: r.gateway, dhcp: r.dhcp,
        networkKey: r.networkKey, firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt,
      })),
      note: 'From the computer\'s own inventory pass. rem0te does not scan or discover networks. A prefix (and so a subnet) is unknown until an agent reports one.',
    };
  }

  async classSuggestion(actor: ActorContext, endpointId: string) {
    const ep = await this.visible(actor, endpointId);
    const controls = await this.controls.effective(ep.customerId);
    const s = await classSuggestionFor(this.prisma, ep.id, controls.protectedClasses as string[]);
    if (!s) throw new NotFoundException('Computer not found');
    return {
      current: s.current,
      suggestion: s.suggestion ? { deviceClass: s.suggestion.suggested, basis: s.suggestion.basis, virtual: s.suggestion.virtual } : null,
      // P24's closed device_class for the class the computer has now (one rule for every reader).
      p24Class: p24DeviceClassOf(s.current, s.virtual, ep.platform),
      inventoryAt: s.inventoryAt, servicesAt: s.servicesAt,
      // Only a Platform Admin applies a device class (PolicyAdminService.setDeviceClass); a suggestion is never applied on its own.
      mayAccept: actor.isPlatformAdmin === true && !!s.suggestion,
    };
  }
}
