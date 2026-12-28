import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit, UnauthorizedException } from '@nestjs/common';
import { Prisma, type PveCtTxn, type PveGuest, type PveSnapshot } from '@prisma/client';
import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { ActionsService } from '../actions/actions.service';
import { openPveStatement } from '../actions/device-result';
import { LINUX_PVE_CT_PACKAGES_INSTALL, LINUX_PVE_CT_PACKAGES_SCAN, LINUX_PVE_CT_RESTART, LINUX_PVE_DISCOVER, LINUX_PVE_SNAPSHOT, LinuxTxn, linuxManifestHash, type CatalogAction } from '../actions/catalog';
import { identityDigest } from '../enrollment/enrolment-identity';
import { isLinuxPlatform } from '../common/platform';
import { assertAssigned } from '../common/unassigned';
import { RejectionGate } from '../common/rejection-audit';
import { LinuxUpdatesService } from '../linux-updates/linux-updates.service';
import { ACTIVE_ROLLOUT } from './pve-gate';
import { PveBackupPolicy, evidenceView, mergeBackups } from './pve-backup';
import { guestBackupHold, policyOf } from './pve-backup-gate';
import { CtPolicy, ctIdentityOf, ctNextStep, ctPreviewPackages, ctRuleApplies, ctWindowAt } from './pve-ct-policy';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import {
  CTID_RE, DISCOVERY_MAX_AGE_MINUTES, PVE_LAB_BLOCKER, PVE_UNPROVEN, PveBackups, PveCTScan, PveDiscovery, PveResultShape, clusterRefusals, inMaintenance, sameContainer, sameGuest, snapshotSpaceRefusal,
  type GuestRow, type PveGuestFact,
} from './pve-model';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const sha256 = (b: string) => createHash('sha256').update(b).digest('hex');
/** A preview older than this is not installed from: preview again. */
const PREVIEW_MAX_AGE_HOURS = 24;
const Reason = z.object({ reason: z.string().trim().min(3).max(500) }).strict();
const PreviewBody = z.object({ reason: z.string().trim().min(3).max(500), names: z.array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$/)).max(200).nullable().default(null) }).strict();
const InstallBody = z.object({ reason: z.string().trim().min(3).max(500), bandwidthKBps: z.union([z.number().int().min(0).max(1_000_000), z.null()]).default(null) }).strict();
const PolicyBody = z.object({ policy: z.unknown(), reason: z.string().trim().min(3).max(500) }).strict();
const LinkBody = z.object({ endpointId: z.union([z.string().regex(ID_RE), z.null()]) }).strict();
const DeviceBody = z.object({ endpointId: z.string().regex(ID_RE), agentSecret: z.string().regex(/^[A-Za-z0-9_-]{16,128}$/), signed: z.unknown() }).strict();
function parse<T>(schema: z.ZodType<T>, raw: unknown, code = 'INVALID_REQUEST'): T {
  const r = schema.safeParse(raw);
  if (!r.success) throw new BadRequestException({ code, message: r.error.issues.slice(0, 3).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
  return r.data;
}

type GuestFields = Pick<PveGuest, 'node' | 'name' | 'status' | 'template' | 'lock' | 'haState' | 'unprivileged' | 'ostype' | 'uuid' | 'ctime' | 'hwaddrs'>;
const guestFields = (g: PveGuestFact): Partial<GuestFields> => ({
  node: g.node, name: g.name, status: g.status, template: g.template, lock: g.lock, haState: g.haState,
  ...(g.detail ? {
    unprivileged: g.detail.unprivileged, ostype: g.detail.ostype, uuid: g.detail.uuid, ctime: g.detail.ctime === null ? null : String(g.detail.ctime),
    hwaddrs: g.detail.hwaddrs as unknown as Prisma.JsonValue,
  } : {}),
});

/**
 * Proxmox VE (0.275, §278, §280): the signed discovery and container scans
 * a node's worker posts, the cluster, node and guest model they build per
 * customer, guest identity (migration, VMID and CTID reuse), the Method A
 * link, and LXC Method B requests. The rolling maintenance is
 * PveRolloutService's. Every change on a device is a plan through
 * ActionsService.createPlan: approvals, the signer, containment and the
 * worker's readiness all apply; nothing here runs anything.
 */
@Injectable()
export class ProxmoxService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Proxmox');
  private readonly rejections = new RejectionGate();
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actions: ActionsService,
    private readonly linux: LinuxUpdatesService,
    private readonly actors: ActorResolverService,
  ) {}

  onModuleInit() { this.timer = setInterval(() => { void this.sweep(); }, 60_000); }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }
  async sweep() {
    if (this.busy) return;
    this.busy = true;
    try { await this.syncTxns(); await this.syncSnapshots(); await this.runCtPolicies(); } catch (e) { this.logger.warn(`sweep: ${(e as Error).message}`); } finally { this.busy = false; }
  }

  // ── The worker's signed statements ────────────────────────────────────────

  private secretMatches(stored: string, offered: string): boolean {
    const a = Buffer.from(stored, 'utf8');
    const b = Buffer.from(sha256(offered), 'utf8');
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private async refusedAudit(tenantId: string | null, customerId: string | null, endpointId: string | null, reason: string) {
    const v = this.rejections.admit(RejectionGate.keyOf(endpointId, reason), Date.now());
    if (!v.write) return;
    await this.audit.log({ action: 'PVE_DISCOVERY_REFUSED', tenantId: tenantId ?? undefined, customerId: customerId ?? undefined, resource: 'endpoint', resourceId: endpointId ?? undefined, meta: { reason, ...(v.suppressed ? { suppressed: v.suppressed } : {}) } });
  }

  /** The device secret, the endpoint's customer, and the key its first signed Linux scan pinned. */
  private async device(raw: unknown, kind: 'discovery' | 'ctScan') {
    const b = DeviceBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'BAD_STATEMENT', message: 'Expected endpointId, agentSecret and signed.' });
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: b.data.endpointId },
      select: { tenantId: true, endpointId: true, agentSecretHash: true, enrolmentSecretSha256: true, endpoint: { select: { customerId: true, tenantId: true, status: true, platform: true } } },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, b.data.agentSecret)) {
      await this.refusedAudit(node?.tenantId ?? null, node?.endpoint?.customerId ?? null, node?.endpointId ?? null, 'unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    const ep = node.endpoint;
    if (!ep?.customerId || ep.status === 'ARCHIVED') throw new NotFoundException('This device is not attached to a customer');
    const endpointId = node.endpointId;
    const tenantId = ep.tenantId ?? node.tenantId ?? null;
    const customerId = ep.customerId;
    const identity = identityDigest(node.agentSecretHash, node.enrolmentSecretSha256);
    const refuse = async (status: 400 | 404 | 409, code: string, message: string): Promise<never> => {
      await this.refusedAudit(tenantId, customerId, endpointId, code);
      if (status === 404) throw new NotFoundException({ code, message });
      throw status === 409 ? new ConflictException({ code, message }) : new BadRequestException({ code, message });
    };
    if (!isLinuxPlatform(ep.platform)) return refuse(409, 'not_linux', 'Only a Linux computer\'s worker posts Proxmox VE statements.');
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { source: true, keyIdentity: true, resultKey: true } });
    const pinned = inv?.source === 'worker_signed' && inv.keyIdentity === identity ? inv.resultKey : null;
    if (!pinned) return refuse(409, 'no_pinned_key', 'No worker key is pinned for this device (it has sent no signed Linux scan), so its statement cannot be verified.');
    const opened = openPveStatement(b.data.signed, pinned, kind);
    if (!opened.ok) return refuse(opened.code === 'pve_key_changed' ? 409 : 400, opened.code, opened.message);
    let json: unknown;
    try { json = JSON.parse(opened.bytes.toString('utf8')); } catch { return refuse(400, 'statement_unreadable', 'The signed statement does not parse.'); }
    return { endpointId, tenantId, customerId, identity, json, refuse };
  }

  /** POST /proxmox/discovery: a node's signed rem0te-pve-discovery/1. */
  async ingestDiscovery(raw: unknown, now = new Date()) {
    const dev = await this.device(raw, 'discovery');
    const p = PveDiscovery.safeParse(dev.json);
    if (!p.success) return dev.refuse(400, 'discovery_unreadable', 'The signed statement is not a rem0te-pve-discovery/1.');
    const d = p.data;
    if (d.endpointId !== dev.endpointId || d.identity !== dev.identity) return dev.refuse(400, 'wrong_device', 'The discovery names another computer.');
    const at = new Date(Date.parse(d.discoveredAt));
    if (Math.abs(at.getTime() - now.getTime()) > 24 * 3_600_000) return dev.refuse(400, 'discovery_stale', 'The discovery is more than a day from this server\'s clock.');
    if (!d.nodes.some((n) => n.local && n.name === d.node)) return dev.refuse(400, 'discovery_unreadable', 'The discovery does not name its own node.');
    const key = d.cluster ? `cluster:${d.cluster.name}` : `standalone:${d.node}`;
    // Replay: a node's discoveries only move forward.
    const mine = await this.prisma.pveNode.findUnique({ where: { endpointId: dev.endpointId }, select: { discoveredAt: true } });
    if (mine?.discoveredAt && mine.discoveredAt.getTime() >= at.getTime()) return dev.refuse(409, 'discovery_not_newer', 'A discovery from this node at or after this time is already stored.');
    const counts = { moved: 0, replaced: 0, created: 0, missing: 0 };
    await this.prisma.$transaction(async (tx) => {
      let cluster = await tx.pveCluster.findUnique({ where: { customerId_key: { customerId: dev.customerId, key } } });
      if (!cluster) {
        cluster = await tx.pveCluster.create({ data: { tenantId: dev.tenantId, customerId: dev.customerId, key, name: d.cluster?.name ?? d.node, standalone: !d.cluster, discovery: d as unknown as Prisma.InputJsonValue, discoveredAt: at, sourceEndpointId: dev.endpointId } });
      } else if (cluster.discoveredAt.getTime() < at.getTime()) {
        cluster = await tx.pveCluster.update({ where: { id: cluster.id }, data: { discovery: d as unknown as Prisma.InputJsonValue, discoveredAt: at, sourceEndpointId: dev.endpointId } });
      }
      // This endpoint is this node; whichever node it was before (another cluster, a renamed node) no longer is.
      await tx.pveNode.updateMany({ where: { endpointId: dev.endpointId, NOT: { clusterId: cluster.id, name: d.node } }, data: { endpointId: null } });
      // 0.300 (pm.pve-backup-other-node-local): this node's own backup evidence, kept on its row.
      const own = { endpointId: dev.endpointId, discoveredAt: at, backups: (d.backups ?? Prisma.DbNull) as Prisma.InputJsonValue };
      for (const n of d.nodes) {
        await tx.pveNode.upsert({
          where: { clusterId_name: { clusterId: cluster.id, name: n.name } },
          create: { tenantId: dev.tenantId, customerId: dev.customerId, clusterId: cluster.id, name: n.name, ...(n.local ? own : {}) },
          update: n.local ? own : {},
        });
      }
      await this.mergeClusterBackups(tx, cluster.id, now);
      if (d.guests && cluster.discoveredAt.getTime() === at.getTime()) await this.reconcileGuests(tx, cluster.id, dev, d, at, counts);
    });
    await this.audit.log({ action: 'PVE_DISCOVERY_RECORDED', tenantId: dev.tenantId ?? undefined, customerId: dev.customerId, resource: 'endpoint', resourceId: dev.endpointId,
      meta: { cluster: key, node: d.node, discoveredAt: d.discoveredAt, nodes: d.nodes.length, guests: d.guests?.length ?? null, errors: d.errors.map((e) => e.code), ...counts } });
    return { accepted: true as const, cluster: key, ...counts };
  }

  /**
   * 0.300 (pm.pve-backup-other-node-local): the cluster's stored discovery
   * carries, as its `backups`, the merge (pve-backup.ts mergeBackups) of the
   * newest discovery's own evidence and every other node's recent one
   * (PveNode.backups, each verified when its node sent it, discovered within
   * DISCOVERY_MAX_AGE_MINUTES). Every reader of the evidence (the gates, the
   * rollout, the views) reads that field, so all see a backup on another
   * node's local storage. A newest discovery with no evidence (a worker before
   * 0.276) is left as it is: unknown.
   */
  private async mergeClusterBackups(tx: Prisma.TransactionClient, clusterId: string, now: Date) {
    const c = await tx.pveCluster.findUnique({ where: { id: clusterId }, select: { discovery: true } });
    const cur = PveDiscovery.safeParse(c?.discovery);
    if (!cur.success) return;
    const rows = await tx.pveNode.findMany({ where: { clusterId, discoveredAt: { gte: new Date(now.getTime() - DISCOVERY_MAX_AGE_MINUTES * 60_000) } }, select: { name: true, backups: true }, orderBy: { name: 'asc' } });
    const self = rows.find((r) => r.name === cur.data.node);
    const ownB = PveBackups.safeParse(self?.backups ?? cur.data.backups ?? null);
    if (!ownB.success) return;
    const others = rows.filter((r) => r.name !== cur.data.node).flatMap((r) => { const x = PveBackups.safeParse(r.backups); return x.success ? [x.data] : []; });
    const merged = mergeBackups([ownB.data, ...others]);
    if (JSON.stringify(merged) === JSON.stringify(cur.data.backups ?? null)) return;
    await tx.pveCluster.update({ where: { id: clusterId }, data: { discovery: { ...cur.data, backups: merged } as unknown as Prisma.InputJsonValue } });
  }

  /** Each discovered guest against the live rows: updated, moved, or a new identity (the old row retired). */
  private async reconcileGuests(tx: Prisma.TransactionClient, clusterId: string, dev: { tenantId: string | null; customerId: string; endpointId: string }, d: PveDiscovery, at: Date, counts: Record<string, number>) {
    const live = await tx.pveGuest.findMany({ where: { clusterId, retiredAt: null } });
    const byKey = new Map(live.map((r) => [`${r.kind}:${r.vmid}`, r]));
    const seen = new Set<string>();
    const audits: Prisma.ActivityLogCreateManyInput[] = [];
    for (const g of d.guests ?? []) {
      const k = `${g.kind}:${g.vmid}`;
      seen.add(k);
      const row = byKey.get(k);
      if (row) {
        const same = sameGuest(row as GuestRow, g);
        if (same.same) {
          const moved = row.node !== g.node;
          await tx.pveGuest.update({ where: { id: row.id }, data: { ...guestFields(g), lastSeenAt: at, missingSince: null, ...(moved ? { movedFrom: row.node, movedAt: at } : {}) } as Prisma.PveGuestUpdateInput });
          if (moved) {
            counts.moved++;
            audits.push(this.audit.entry({ action: 'PVE_GUEST_MIGRATED', tenantId: dev.tenantId ?? undefined, customerId: dev.customerId, resource: 'pve_guest', resourceId: row.id, meta: { kind: g.kind, vmid: g.vmid, from: row.node, to: g.node, generation: row.generation } }) as unknown as Prisma.ActivityLogCreateManyInput);
          }
          continue;
        }
        await tx.pveGuest.update({ where: { id: row.id }, data: { retiredAt: at, retiredReason: same.why } });
        const created = await tx.pveGuest.create({ data: { tenantId: dev.tenantId, customerId: dev.customerId, clusterId, kind: g.kind, vmid: g.vmid, generation: row.generation + 1, lastSeenAt: at, hwaddrs: [], ...guestFields(g) } as Prisma.PveGuestUncheckedCreateInput });
        counts.replaced++;
        audits.push(this.audit.entry({ action: 'PVE_GUEST_REPLACED', tenantId: dev.tenantId ?? undefined, customerId: dev.customerId, resource: 'pve_guest', resourceId: created.id, meta: { kind: g.kind, vmid: g.vmid, retired: row.id, generation: created.generation, why: same.why } }) as unknown as Prisma.ActivityLogCreateManyInput);
        continue;
      }
      const last = await tx.pveGuest.findFirst({ where: { clusterId, kind: g.kind, vmid: g.vmid }, orderBy: { generation: 'desc' }, select: { generation: true } });
      await tx.pveGuest.create({ data: { tenantId: dev.tenantId, customerId: dev.customerId, clusterId, kind: g.kind, vmid: g.vmid, generation: (last?.generation ?? 0) + 1, lastSeenAt: at, hwaddrs: [], ...guestFields(g) } as Prisma.PveGuestUncheckedCreateInput });
      counts.created++;
    }
    const gone = live.filter((r) => !seen.has(`${r.kind}:${r.vmid}`) && !r.missingSince).map((r) => r.id);
    if (gone.length) { await tx.pveGuest.updateMany({ where: { id: { in: gone } }, data: { missingSince: at } }); counts.missing = gone.length; }
    if (audits.length) await tx.activityLog.createMany({ data: audits });
  }

  /** POST /proxmox/ct-scan: a container's signed scan, from the node that hosts it (Method B). */
  async ingestCtScan(raw: unknown, now = new Date()) {
    const dev = await this.device(raw, 'ctScan');
    const p = PveCTScan.safeParse(dev.json);
    if (!p.success) return dev.refuse(400, 'ct_scan_unreadable', 'The signed statement is not a rem0te-pve-ct-scan/1.');
    const s = p.data;
    if (s.endpointId !== dev.endpointId || s.identity !== dev.identity || s.scan.endpointId !== dev.endpointId) return dev.refuse(400, 'wrong_device', 'The scan names another computer.');
    const at = new Date(Date.parse(s.scannedAt));
    if (Math.abs(at.getTime() - now.getTime()) > 24 * 3_600_000) return dev.refuse(400, 'ct_scan_stale', 'The scan is more than a day from this server\'s clock.');
    const node = await this.prisma.pveNode.findUnique({ where: { endpointId: dev.endpointId }, select: { clusterId: true, name: true } });
    if (!node || node.name !== s.node) return dev.refuse(409, 'wrong_node', 'This device is not the Proxmox VE node the scan names: discover it first.');
    const guest = await this.prisma.pveGuest.findFirst({ where: { clusterId: node.clusterId, kind: 'lxc', vmid: Number(s.ctid), retiredAt: null } });
    if (!guest) return dev.refuse(404, 'no_guest', 'The cluster has no such container: discover the node first.');
    if (guest.scannedAt && guest.scannedAt.getTime() >= at.getTime()) return dev.refuse(409, 'ct_scan_not_newer', 'A scan of this container at or after this time is already stored.');
    const same = sameContainer(guest.fingerprint, s.fingerprint);
    const scanJson = s.scan as unknown as Prisma.InputJsonValue;
    let id = guest.id;
    await this.prisma.$transaction(async (tx) => {
      const moved = guest.node !== s.node ? { node: s.node, movedFrom: guest.node, movedAt: at } : {};
      if (same === 'replaced') {
        // CTID reuse: another container under this CTID. The old identity's approvals, previews and history stay with it.
        const u = await tx.pveGuest.updateMany({ where: { id: guest.id, retiredAt: null }, data: { retiredAt: at, retiredReason: 'the container\'s own fingerprint changed: another container under this CTID' } });
        if (!u.count) throw new ConflictException({ code: 'GUEST_CHANGED', message: 'The container changed at the same moment.' });
        const created = await tx.pveGuest.create({ data: {
          tenantId: guest.tenantId, customerId: guest.customerId, clusterId: guest.clusterId, kind: 'lxc', vmid: guest.vmid, generation: guest.generation + 1,
          node: s.node, name: guest.name, status: guest.status, template: guest.template, lock: guest.lock, haState: guest.haState, unprivileged: guest.unprivileged,
          ostype: guest.ostype, hwaddrs: guest.hwaddrs as Prisma.InputJsonValue, fingerprint: s.fingerprint, lastSeenAt: at, scan: scanJson, scannedAt: at,
        } });
        id = created.id;
        await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_GUEST_REPLACED', tenantId: guest.tenantId ?? undefined, customerId: guest.customerId, resource: 'pve_guest', resourceId: created.id, meta: { kind: 'lxc', vmid: guest.vmid, retired: guest.id, generation: created.generation, why: 'fingerprint changed (CTID reuse)' } }) });
      } else {
        await tx.pveGuest.update({ where: { id: guest.id }, data: { ...moved, scan: scanJson, scannedAt: at, ...(same === 'first' ? { fingerprint: s.fingerprint } : {}) } });
      }
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_CT_SCAN_RECORDED', tenantId: guest.tenantId ?? undefined, customerId: guest.customerId, resource: 'pve_guest', resourceId: id, meta: { ctid: s.ctid, node: s.node, fingerprint: same, updates: s.scan.updates.length, errors: s.scan.errors.map((e) => e.code) } }) });
    });
    return { accepted: true as const, guestId: id, identity: same };
  }

  // ── Who sees what ─────────────────────────────────────────────────────────

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived) throw new NotFoundException('Customer not found');
    return b;
  }

  /** The node endpoints of a cluster this person sees; a cluster none of whose nodes they see is not theirs. */
  async visibleCluster(actor: ActorContext, clusterId: string) {
    if (!ID_RE.test(clusterId)) throw new NotFoundException('Cluster not found');
    const c = await this.prisma.pveCluster.findUnique({ where: { id: clusterId }, include: { nodes: true } });
    if (!c) throw new NotFoundException('Cluster not found');
    await this.acl.assertBusinessInScope(actor, c.customerId).catch(() => { throw new NotFoundException('Cluster not found'); });
    const eps = c.nodes.map((n) => n.endpointId).filter((x): x is string => !!x);
    const visible = eps.length ? await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor, c.customerId), { id: { in: eps } }] }, select: { id: true, name: true, hostname: true } }) : [];
    if (!visible.length) throw new NotFoundException('Cluster not found');
    return { cluster: c, visible: new Map(visible.map((e) => [e.id, e.hostname ?? e.name])) };
  }

  /** A live guest and the endpoint of the node it is on, in this person's scope (computers:view on that node). */
  private async guestFor(actor: ActorContext, guestId: string) {
    if (!ID_RE.test(guestId)) throw new NotFoundException('Guest not found');
    const g = await this.prisma.pveGuest.findUnique({ where: { id: guestId } });
    if (!g) throw new NotFoundException('Guest not found');
    const node = await this.prisma.pveNode.findUnique({ where: { clusterId_name: { clusterId: g.clusterId, name: g.node } }, select: { endpointId: true } });
    if (!node?.endpointId) {
      // Without a node worker nobody's scope can be shown for it: the customer's people with every device see it.
      await this.acl.assertBusinessInScope(actor, g.customerId).catch(() => { throw new NotFoundException('Guest not found'); });
      const all = await this.prisma.pveNode.findMany({ where: { clusterId: g.clusterId, endpointId: { not: null } }, select: { endpointId: true } });
      const vis = all.length ? await this.prisma.endpoint.count({ where: { AND: [this.acl.endpointVisibilityWhere(actor, g.customerId), { id: { in: all.map((x) => x.endpointId!) } }] } }) : 0;
      if (!vis) throw new NotFoundException('Guest not found');
      return { g, nodeEndpointId: null as string | null };
    }
    await this.acl.assertEndpointInScope(actor, node.endpointId, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Guest not found'); });
    return { g, nodeEndpointId: node.endpointId };
  }

  private latest(c: { discovery: unknown }): PveDiscovery | null {
    const p = PveDiscovery.safeParse(c.discovery);
    return p.success ? p.data : null;
  }

  /** Clusters of a customer this person sees, with each node's state and the safety rules a maintenance would meet now. */
  async clusters(actor: ActorContext, businessId: unknown, now = new Date()) {
    const b = await this.customer(actor, businessId);
    const rows = await this.prisma.pveCluster.findMany({ where: { customerId: b.id }, include: { nodes: true }, orderBy: { name: 'asc' }, take: 100 });
    const eps = rows.flatMap((c) => c.nodes.map((n) => n.endpointId)).filter((x): x is string => !!x);
    const visible = eps.length ? new Set((await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { id: { in: eps } }] }, select: { id: true } })).map((e) => e.id)) : new Set<string>();
    const out = [];
    for (const c of rows) {
      if (!c.nodes.some((n) => n.endpointId && visible.has(n.endpointId))) continue;
      out.push(await this.clusterSummary(c, now));
    }
    return { clusters: out, unproven: PVE_UNPROVEN, blocker: PVE_LAB_BLOCKER };
  }

  private async clusterSummary(c: { id: string; name: string; key: string; standalone: boolean; discovery: unknown; discoveredAt: Date; nodes: { name: string; endpointId: string | null; discoveredAt: Date | null }[] }, now: Date) {
    const d = this.latest(c);
    const [guests, rollout] = await Promise.all([
      this.prisma.pveGuest.groupBy({ by: ['kind'], where: { clusterId: c.id, retiredAt: null }, _count: { _all: true } }),
      this.prisma.pveRollout.findFirst({ where: { clusterId: c.id, state: { in: [...ACTIVE_ROLLOUT] } }, select: { id: true, state: true, current: true, step: true, policy: true } }),
    ]);
    return {
      id: c.id, name: c.name, standalone: c.standalone, discoveredAt: c.discoveredAt.toISOString(), ageMinutes: Math.round((now.getTime() - c.discoveredAt.getTime()) / 60_000),
      quorate: d?.cluster?.quorate ?? null, qdevice: d?.cluster?.qdevice ?? null, votes: d?.cluster ? { expected: d.cluster.expectedVotes, total: d.cluster.totalVotes, quorum: d.cluster.quorum } : null,
      ha: d?.ha ? { quorum: d.ha.quorum, unresolved: d.ha.resources.filter((r) => ['error', 'fence', 'recovery'].includes(r.state)).map((r) => `${r.sid} (${r.state})`) } : null,
      ceph: d?.ceph ? { health: d.ceph.health, checks: d.ceph.checks, pgsTotal: d.ceph.pgsTotal, pgsActiveClean: d.ceph.pgsActiveClean } : null,
      nodes: c.nodes.map((n) => {
        const f = d?.nodes.find((x) => x.name === n.name);
        return { name: n.name, endpointId: n.endpointId, online: f?.online ?? null, inMaintenance: inMaintenance(f), votes: f?.votes ?? null, pveVersion: n.endpointId && d?.node === n.name ? d.pveVersion : null, discoveredAt: n.discoveredAt?.toISOString() ?? null };
      }).sort((a, b) => a.name.localeCompare(b.name)),
      vms: guests.find((x) => x.kind === 'qemu')?._count._all ?? 0, containers: guests.find((x) => x.kind === 'lxc')?._count._all ?? 0,
      // What entering maintenance on each node would meet now (the rollout decides again before every step).
      safety: d ? Object.fromEntries(c.nodes.map((n) => [n.name, clusterRefusals(d, n.name, 'enter', false)])) : null,
      errors: d?.errors ?? [],
      rollout: rollout ? { id: rollout.id, state: rollout.state, node: ((rollout.policy as { order?: string[] }).order ?? [])[rollout.current] ?? null, step: rollout.step } : null,
    };
  }

  /** One cluster: nodes, guests (each container's method), rollouts. */
  async cluster(actor: ActorContext, id: string, now = new Date()) {
    const { cluster: c } = await this.visibleCluster(actor, id);
    await this.syncTxns(c.id);
    const guests = await this.prisma.pveGuest.findMany({ where: { clusterId: c.id, retiredAt: null }, orderBy: [{ node: 'asc' }, { vmid: 'asc' }], take: 2000 });
    const methods = await this.methodsOf(c.customerId, guests);
    const rollouts = await this.prisma.pveRollout.findMany({ where: { clusterId: c.id }, orderBy: { createdAt: 'desc' }, take: 10 });
    const nodeEps = c.nodes.map((n) => n.endpointId).filter((x): x is string => !!x);
    const eps = nodeEps.length ? await this.prisma.endpoint.findMany({ where: { id: { in: nodeEps } }, select: { id: true, hostname: true, name: true } }) : [];
    const { policy, unreadable } = policyOf(c.backupPolicy);
    const d = this.latest(c);
    return {
      ...(await this.clusterSummary(c, now)),
      nodeEndpoints: eps.map((e) => ({ id: e.id, name: e.hostname ?? e.name })),
      guests: guests.map((g) => this.guestView(g, methods.get(g.id) ?? null)),
      // 0.276 (§281): the backup policy and each guest's evidence from the latest signed discovery.
      backupPolicy: { policy, unreadable, mayEdit: !this.linux.approverRefusal(actor, c.customerId, null) },
      backups: evidenceView(d, guests.filter((g) => !g.template).map((g) => ({ kind: g.kind, vmid: g.vmid })), policy, now),
      rollouts: rollouts.map((r) => ({ id: r.id, state: r.state, current: r.current, step: r.step, order: (r.policy as { order?: string[] }).order ?? [], haltCode: r.haltCode, createdAt: r.createdAt.toISOString(), completedAt: r.completedAt?.toISOString() ?? null })),
      unproven: PVE_UNPROVEN,
    };
  }

  private guestView(g: PveGuest, methodA: { endpointId: string; how: 'linked' | 'mac' } | null) {
    const updates = Array.isArray((g.scan as { updates?: unknown[] } | null)?.updates) ? (g.scan as { updates: unknown[] }).updates.length : null;
    return {
      id: g.id, kind: g.kind, vmid: g.vmid, generation: g.generation, name: g.name, node: g.node, status: g.status, template: g.template, lock: g.lock, haState: g.haState,
      unprivileged: g.unprivileged, ostype: g.ostype, missingSince: g.missingSince?.toISOString() ?? null, movedFrom: g.movedFrom, movedAt: g.movedAt?.toISOString() ?? null,
      fingerprint: g.fingerprint ? `${g.fingerprint.slice(0, 12)}…` : null, scannedAt: g.scannedAt?.toISOString() ?? null, updates,
      method: g.kind !== 'lxc' ? null : methodA ? 'A' : 'B', methodA, linkedEndpointId: g.linkedEndpointId,
    };
  }

  /**
   * Method A for each container: a person linked it to an endpoint whose
   * management worker runs inside it, or an endpoint of the same customer
   * with a worker carries one of its MAC addresses. Either way it is managed
   * from inside, never also from its node.
   */
  private async methodsOf(customerId: string, guests: PveGuest[]) {
    const out = new Map<string, { endpointId: string; how: 'linked' | 'mac' }>();
    const cts = guests.filter((g) => g.kind === 'lxc');
    if (!cts.length) return out;
    // Every device of the customer with a worker (bounded); matched here, so a MAC address's case never decides.
    const eps = await this.prisma.endpoint.findMany({ where: { customerId, linuxWorkerSha256: { not: null } }, select: { id: true, macAddress: true }, take: 5000 });
    const byId = new Set(eps.map((e) => e.id));
    for (const g of cts) {
      if (g.linkedEndpointId && byId.has(g.linkedEndpointId)) { out.set(g.id, { endpointId: g.linkedEndpointId, how: 'linked' }); continue; }
      const macs = Array.isArray(g.hwaddrs) ? (g.hwaddrs as string[]) : [];
      const m = eps.find((e) => e.macAddress && macs.includes(e.macAddress.toLowerCase()));
      if (m) out.set(g.id, { endpointId: m.id, how: 'mac' });
    }
    return out;
  }

  async guest(actor: ActorContext, id: string) {
    const { g, nodeEndpointId } = await this.guestFor(actor, id);
    await this.syncTxns(g.clusterId);
    const methods = await this.methodsOf(g.customerId, [g]);
    await this.syncSnapshots(g.clusterId);
    const txns = await this.prisma.pveCtTxn.findMany({ where: { guestId: g.id }, orderBy: { createdAt: 'desc' }, take: 25 });
    const snaps = await this.prisma.pveSnapshot.findMany({ where: { guestId: g.id }, orderBy: { createdAt: 'desc' }, take: 25 });
    const snapWhy = await this.snapshotRefusalOf(g, nodeEndpointId);
    const scan = g.scan as { updates?: { name: string; arch: string; installed: string | null; candidate: string; security: boolean | null; kernel: boolean; held: boolean; protected: boolean; repo: string }[]; pm?: { kind: string }; os?: { pretty: string }; reboot?: { required: boolean | null } } | null;
    const why = g.kind === 'lxc' ? await this.ctRefusal(g, nodeEndpointId, methods.get(g.id) ?? null) : { code: 'NOT_A_CONTAINER', message: 'Only containers are patched from their node; a VM is managed by the worker inside it.' };
    return {
      ...this.guestView(g, methods.get(g.id) ?? null), nodeEndpointId, retiredAt: g.retiredAt?.toISOString() ?? null, retiredReason: g.retiredReason,
      scan: scan ? { pm: scan.pm?.kind ?? null, os: scan.os?.pretty ?? null, rebootRequired: scan.reboot?.required ?? null,
        updates: (scan.updates ?? []).slice(0, 500).map((u) => ({ name: u.name, arch: u.arch, installed: u.installed, candidate: u.candidate, security: u.security, kernel: u.kernel, held: u.held, protected: u.protected, repo: u.repo })) } : null,
      possible: why ? { ok: false, code: why.code, reason: why.message } : { ok: true, code: null, reason: null },
      txns: txns.map((t) => this.txnView(t)),
      // 0.276 (§282): Rem0te's snapshots of this guest identity, and whether one can be asked for now.
      snapshots: snaps.map((x) => this.snapshotView(x)),
      snapshotPossible: snapWhy ? { ok: false, code: snapWhy.code, reason: snapWhy.message } : { ok: true, code: null, reason: null },
      // 0.311 (§317): this container identity's rule and window (scan and preview only), if any.
      ctPolicy: await (async () => { const id = ctIdentityOf(g); if (!id) return null; const r = await this.prisma.pveCtPolicy.findUnique({ where: { clusterId_vmid_ctime: id } }); return r ? this.ctPolicyView(r) : null; })(),
      ctPolicyPossible: !!ctIdentityOf(g) && !g.retiredAt && !methods.get(g.id),
      unproven: PVE_UNPROVEN,
    };
  }

  private snapshotView(x: PveSnapshot) {
    const r = x.result as { outcome?: string; reason?: string; detail?: string } | null;
    return { id: x.id, name: x.name, status: x.status, jobId: x.jobId, takenAt: x.takenAt?.toISOString() ?? null, verified: x.verified, outcome: r?.outcome ?? null, reasonCode: r?.reason ?? null, detail: r?.detail ?? null, reason: x.reason, createdAt: x.createdAt.toISOString(), completedAt: x.completedAt?.toISOString() ?? null };
  }

  private txnView(t: PveCtTxn) {
    const r = t.result as { outcome?: string; reason?: string; detail?: string } | null;
    return { id: t.id, kind: t.kind, status: t.status, jobId: t.jobId, ctid: t.containerId, manifestSha256: t.manifestSha256, packages: t.packages, outcome: r?.outcome ?? null, reasonCode: r?.reason ?? null, detail: r?.detail ?? null, reason: t.reason, createdAt: t.createdAt.toISOString(), completedAt: t.completedAt?.toISOString() ?? null };
  }

  // ── Requests ──────────────────────────────────────────────────────────────

  private async nodeEndpoint(actor: ActorContext, endpointId: string) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    if (!isLinuxPlatform(ep.platform)) throw new ConflictException({ code: 'NOT_LINUX', message: 'Proxmox VE runs on Linux: this is not a Linux computer.' });
    return ep;
  }

  /** linux.pve.discover@1 on one node. */
  async requestDiscover(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    const b = parse(Reason, raw);
    const ep = await this.nodeEndpoint(actor, endpointId);
    const job = await this.actions.createPlan(actor, { action: LINUX_PVE_DISCOVER, endpointIds: [ep.id], params: {}, reason: b.reason, startsInMinutes: 0, windowHours: 4, freshMethod });
    await this.audit.log({ action: 'PVE_DISCOVER_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: ep.id, meta: { jobId: job.id } });
    return { job: await this.actions.view(job, actor) };
  }

  /** Why Method B cannot act on this container now, or null. */
  private async ctRefusal(g: PveGuest, nodeEndpointId: string | null, methodA: { endpointId: string; how: string } | null): Promise<{ code: string; message: string } | null> {
    if (g.kind !== 'lxc') return { code: 'NOT_A_CONTAINER', message: 'Only containers are patched from their node.' };
    if (g.retiredAt) return { code: 'GUEST_REPLACED', message: `This container identity was retired (${g.retiredReason ?? 'replaced'}); use the current one.` };
    if (g.missingSince) return { code: 'GUEST_MISSING', message: 'The latest discovery no longer lists this container.' };
    if (!nodeEndpointId) return { code: 'NODE_HAS_NO_WORKER', message: `Its node, ${g.node}, has no Linux management worker that has discovered itself: install the worker there and discover it.` };
    if (g.template) return { code: 'CT_TEMPLATE', message: 'A template is never patched.' };
    if (g.lock) return { code: 'CT_LOCKED', message: `The container is locked (${g.lock}): a backup, snapshot or migration holds it.` };
    if (g.status !== 'running') return { code: 'CT_NOT_RUNNING', message: `The container is ${g.status}: a stopped container is never started to be patched.` };
    if (methodA) return { code: 'MANAGED_IN_CONTAINER', message: `This container runs Rem0te's management worker itself (Method A, ${methodA.how === 'linked' ? 'linked' : 'matched by its MAC address'}): it is patched from inside, never also from its node.` };
    const r = await this.prisma.pveRollout.findFirst({ where: { clusterId: g.clusterId, state: { in: [...ACTIVE_ROLLOUT] } }, select: { policy: true, current: true } });
    if (r && ((r.policy as { order?: string[] }).order ?? [])[r.current] === g.node) return { code: 'NODE_IN_MAINTENANCE', message: `Its node, ${g.node}, is under maintenance: its containers wait until it is back.` };
    return null;
  }

  private async ctTarget(actor: ActorContext, guestId: string) {
    const first = await this.guestFor(actor, guestId);
    // What the node already reported decides what is still in flight (and a CTID reuse it found).
    await this.syncTxns(first.g.clusterId);
    const { g, nodeEndpointId } = await this.guestFor(actor, guestId);
    const methods = await this.methodsOf(g.customerId, [g]);
    const why = await this.ctRefusal(g, nodeEndpointId, methods.get(g.id) ?? null);
    if (why) throw new ConflictException(why);
    const ep = await this.nodeEndpoint(actor, nodeEndpointId!);
    return { g, ep };
  }

  private async requestCt(actor: ActorContext, g: PveGuest, ep: { id: string; tenantId: string | null; customerId: string | null }, action: CatalogAction, params: Record<string, unknown>,
    t: { kind: string; reason: string; packages?: unknown[]; manifest?: LinuxTxn; previewOfId?: string }, freshMethod: string | null) {
    const job = await this.actions.createPlan(actor, { action, endpointIds: [ep.id], params, reason: t.reason, startsInMinutes: 0, windowHours: Math.min(4, action.maxWindowHours ?? 24), freshMethod });
    try {
      const row = await this.prisma.$transaction(async (tx) => {
        const r = await tx.pveCtTxn.create({ data: {
          tenantId: ep.tenantId, customerId: g.customerId, guestId: g.id, endpointId: ep.id, containerId: String(g.vmid), fingerprint: g.fingerprint, kind: t.kind, status: 'requested', jobId: job.id,
          manifest: (t.manifest ?? Prisma.DbNull) as Prisma.InputJsonValue, manifestSha256: t.manifest?.manifestSha256 ?? null, packages: (t.packages ?? []) as Prisma.InputJsonValue,
          previewOfId: t.previewOfId ?? null, requestedById: actor.userId, reason: t.reason,
        } });
        await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_CT_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: g.customerId, resource: 'pve_guest', resourceId: g.id,
          meta: { kind: t.kind, ctid: g.vmid, generation: g.generation, node: g.node, endpointId: ep.id, jobId: job.id, action: `${action.id}@${action.version}`, manifestSha256: t.manifest?.manifestSha256 ?? null, packages: t.packages?.length ?? 0 } }) });
        return r;
      });
      return this.txnView(row);
    } catch (e) {
      await this.actions.cancel(actor, job.id).catch(() => undefined);
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'CT_CHANGE_IN_FLIGHT', message: 'An install or restart of this container is already waiting or running. One at a time.' });
      throw e;
    }
  }

  async ctScan(actor: ActorContext, guestId: string, raw: unknown, freshMethod: string | null) {
    const b = parse(Reason, raw);
    const { g, ep } = await this.ctTarget(actor, guestId);
    return this.requestCt(actor, g, ep, LINUX_PVE_CT_PACKAGES_SCAN, { ctid: String(g.vmid), fingerprint: g.fingerprint, mode: 'scan' }, { kind: 'scan', reason: b.reason }, freshMethod);
  }

  /** A preview of the container's updates (all, or the named ones), never a kernel and never a held package. */
  async ctPreview(actor: ActorContext, guestId: string, raw: unknown, freshMethod: string | null) {
    const b = parse(PreviewBody, raw);
    const { g, ep } = await this.ctTarget(actor, guestId);
    if (!g.fingerprint || !g.scan || !g.scannedAt) throw new ConflictException({ code: 'NO_CT_SCAN', message: 'This container has no signed scan from its node yet (and so no known identity): scan it first.' });
    const ups = ((g.scan as { updates?: { name: string; arch: string; candidate: string; kernel: boolean; held: boolean }[] }).updates ?? []);
    const named = b.names ? new Set(b.names) : null;
    const kernel = ups.filter((u) => u.kernel && (!named || named.has(u.name))).map((u) => u.name);
    if (named && kernel.length) throw new ConflictException({ code: 'KERNEL_IN_CONTAINER', message: `A container shares its node's kernel; these are maintained with the node: ${kernel.join(', ')}.` });
    const pick = ups.filter((u) => !u.kernel && !u.held && (!named || named.has(u.name)));
    if (!pick.length) throw new ConflictException({ code: 'NOTHING_TO_PREVIEW', message: 'The container\'s latest scan lists no update that can be installed in it (kernels and held packages never are).' });
    const packages = pick.slice(0, 200).map((u) => ({ name: u.name, arch: u.arch, version: u.candidate })).sort((x, y) => `${x.name}\u0000${x.arch}`.localeCompare(`${y.name}\u0000${y.arch}`));
    return this.requestCt(actor, g, ep, LINUX_PVE_CT_PACKAGES_SCAN, { ctid: String(g.vmid), fingerprint: g.fingerprint, mode: 'preview', downloadOnly: false, packages }, { kind: 'preview', reason: b.reason, packages }, freshMethod);
  }

  /** Install exactly a completed preview of this same container identity. */
  async ctInstall(actor: ActorContext, txnId: string, raw: unknown, freshMethod: string | null, now = new Date()) {
    const b = parse(InstallBody, raw);
    if (!ID_RE.test(txnId)) throw new NotFoundException('Transaction not found');
    const p = await this.prisma.pveCtTxn.findUnique({ where: { id: txnId } });
    if (!p) throw new NotFoundException('Transaction not found');
    const { g, ep } = await this.ctTarget(actor, p.guestId);
    await this.syncTxns(g.clusterId);
    const fresh = (await this.prisma.pveCtTxn.findUnique({ where: { id: txnId } }))!;
    if (fresh.kind !== 'preview' || fresh.status !== 'succeeded' || !fresh.manifest) throw new ConflictException({ code: 'NOT_A_PREVIEW', message: 'Only a completed preview is installed.' });
    if (!fresh.completedAt || now.getTime() - fresh.completedAt.getTime() > PREVIEW_MAX_AGE_HOURS * 3_600_000) throw new ConflictException({ code: 'PREVIEW_STALE', message: `The preview is more than ${PREVIEW_MAX_AGE_HOURS} hours old. Preview again.` });
    if (fresh.fingerprint !== g.fingerprint || fresh.endpointId !== ep.id) throw new ConflictException({ code: 'GUEST_CHANGED', message: 'The container (or the node hosting it) changed since this preview. Preview again.' });
    const m = LinuxTxn.safeParse(fresh.manifest);
    const ident = identityDigestOf(ep);
    if (!m.success || m.data.endpointId !== ep.id || (ident && m.data.identity !== ident) || m.data.downloadOnly || linuxManifestHash(m.data) !== m.data.manifestSha256) throw new ConflictException({ code: 'MANIFEST_INVALID', message: 'The preview\'s transaction is not one this node can install. Preview again.' });
    if (m.data.kernel) throw new ConflictException({ code: 'KERNEL_IN_CONTAINER', message: 'The transaction names a kernel package: a container shares its node\'s kernel.' });
    // 0.276 (§281, §282): the cluster's backup prerequisites for a container install: a recent backup and, if asked, a snapshot.
    const bk = await guestBackupHold(this.prisma, g, now);
    if (bk) throw new ConflictException(bk);
    const packages = m.data.ops.map((o) => ({ name: o.name, arch: o.arch, version: o.to }));
    return this.requestCt(actor, g, ep, LINUX_PVE_CT_PACKAGES_INSTALL, { ctid: String(g.vmid), fingerprint: g.fingerprint, manifest: m.data, bandwidthKBps: b.bandwidthKBps },
      { kind: 'install', reason: b.reason, packages, manifest: m.data, previewOfId: fresh.id }, freshMethod);
  }

  async ctRestart(actor: ActorContext, guestId: string, raw: unknown, freshMethod: string | null) {
    const b = parse(Reason, raw);
    const { g, ep } = await this.ctTarget(actor, guestId);
    if (!g.fingerprint) throw new ConflictException({ code: 'NO_CT_SCAN', message: 'This container has no signed scan from its node yet (and so no known identity): scan it first.' });
    return this.requestCt(actor, g, ep, LINUX_PVE_CT_RESTART, { ctid: String(g.vmid), fingerprint: g.fingerprint }, { kind: 'restart', reason: b.reason }, freshMethod);
  }

  // ── Backups (0.276, §281, §282) ───────────────────────────────────────────

  /** Set or clear a cluster's backup policy: the Linux approvers' reach over its customer, audited in the same transaction. */
  async setBackupPolicy(actor: ActorContext, clusterId: string, raw: unknown) {
    const b = parse(PolicyBody, raw);
    let next: PveBackupPolicy | null = null;
    if (b.policy !== null) {
      const p = PveBackupPolicy.safeParse(b.policy);
      if (!p.success) throw new BadRequestException({ code: 'BAD_POLICY', message: p.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
      next = p.data;
    }
    const { cluster: c } = await this.visibleCluster(actor, clusterId);
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not change a backup policy.' });
    const why = this.linux.approverRefusal(actor, c.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    await this.prisma.$transaction(async (tx) => {
      await tx.pveCluster.update({ where: { id: c.id }, data: { backupPolicy: next === null ? Prisma.DbNull : (next as unknown as Prisma.InputJsonValue) } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_BACKUP_POLICY_SET', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId ?? undefined, customerId: c.customerId, resource: 'pve_cluster', resourceId: c.id,
        meta: { cluster: c.key, before: (c.backupPolicy ?? null) as Prisma.JsonValue, after: next as unknown as Prisma.JsonValue, reason: b.reason } }) });
    });
    return this.cluster(actor, c.id);
  }

  // ── Per-container rules and windows (0.311, §317) ────────────────────────

  private ctPolicyView(r: { id: string; policy: unknown; revision: number; ctime: string; scanKey: string | null; scanJobId: string | null; previewKey: string | null; previewJobId: string | null; lastCode: string | null; lastMessage: string | null; lastAt: Date | null; updatedAt: Date }) {
    return { id: r.id, policy: r.policy, revision: r.revision, ctime: r.ctime, scanWindow: r.scanKey, scanJobId: r.scanJobId, previewWindow: r.previewKey, previewJobId: r.previewJobId,
      last: r.lastCode ? { code: r.lastCode, message: r.lastMessage, at: r.lastAt?.toISOString() ?? null } : null, updatedAt: r.updatedAt.toISOString() };
  }

  /**
   * Set or clear one container's approval rule and maintenance window. The
   * Linux approvers' reach over the customer; audited. Bound to the container
   * identity (cluster, CTID, creation time): a container without a known
   * creation time, or managed from inside (Method A), cannot have one.
   */
  async setCtPolicy(actor: ActorContext, guestId: string, raw: unknown) {
    const b = parse(PolicyBody, raw);
    let next: CtPolicy | null = null;
    if (b.policy !== null) {
      const p = CtPolicy.safeParse(b.policy);
      if (!p.success) throw new BadRequestException({ code: 'BAD_POLICY', message: p.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
      next = p.data;
    }
    const { g } = await this.guestFor(actor, guestId);
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not change a container\'s rules.' });
    const why = this.linux.approverRefusal(actor, g.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const id = ctIdentityOf(g);
    if (!id || g.retiredAt) throw new ConflictException({ code: 'CT_NO_IDENTITY', message: 'Only a live container whose creation time the discovery read can have a rule: a rule is bound to cluster, CTID and creation time.' });
    if (next && (await this.methodsOf(g.customerId, [g])).get(g.id)) throw new ConflictException({ code: 'MANAGED_IN_CONTAINER', message: 'This container runs Rem0te\'s worker itself (Method A): its windows are the Linux maintenance policies of that device.' });
    const where = { clusterId_vmid_ctime: { clusterId: id.clusterId, vmid: id.vmid, ctime: id.ctime } };
    await this.prisma.$transaction(async (tx) => {
      const before = await tx.pveCtPolicy.findUnique({ where });
      if (!next) { if (before) await tx.pveCtPolicy.delete({ where }); }
      else if (before) await tx.pveCtPolicy.update({ where, data: { policy: next as unknown as Prisma.InputJsonValue, revision: { increment: 1 }, updatedById: actor.userId, scanKey: null, previewKey: null, lastCode: null, lastMessage: null } });
      else await tx.pveCtPolicy.create({ data: { tenantId: g.tenantId, customerId: g.customerId, clusterId: id.clusterId, vmid: id.vmid, ctime: id.ctime, policy: next as unknown as Prisma.InputJsonValue, createdById: actor.userId, updatedById: actor.userId } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_CT_POLICY_SET', actorId: actor.userId, actorIp: actor.ip, tenantId: g.tenantId ?? undefined, customerId: g.customerId, resource: 'pve_guest', resourceId: g.id,
        meta: { ctid: g.vmid, ctime: id.ctime, before: (before?.policy ?? null) as Prisma.JsonValue, after: next as unknown as Prisma.JsonValue, reason: b.reason } }) });
    });
    return this.guest(actor, g.id);
  }

  /**
   * The sweep's part (§317): for each rule whose container identity is live
   * and whose window is open, ask for this window's scan, then (once a scan
   * of this window has arrived) its preview of the packages the rule names,
   * on the rule author's behalf through the same requests a person makes.
   * Each is an ordinary plan with its own approver. Never an install.
   */
  async runCtPolicies(now = new Date()) {
    const rules = await this.prisma.pveCtPolicy.findMany({ take: 500, orderBy: { createdAt: 'asc' } });
    for (const r of rules) {
      const note = (code: string, message: string) => this.prisma.pveCtPolicy.update({ where: { id: r.id }, data: { lastCode: code, lastMessage: message.slice(0, 300), lastAt: now } });
      try {
        const pol = CtPolicy.safeParse(r.policy);
        if (!pol.success) { await note('policy_unreadable', 'The stored rule is not one this version reads; nothing is asked for.'); continue; }
        const g = await this.prisma.pveGuest.findFirst({ where: { clusterId: r.clusterId, vmid: r.vmid, kind: 'lxc', ctime: r.ctime, retiredAt: null } });
        if (!g || !ctRuleApplies(r, g)) { if (r.lastCode !== 'container_not_present') await note('container_not_present', 'No live container with this CTID and creation time: a new container under the same CTID does not inherit the rule.'); continue; }
        const w = ctWindowAt(now, pol.data.window);
        if (!w) continue;
        const step = ctNextStep(pol.data, w, { scanKey: r.scanKey, previewKey: r.previewKey, scannedAt: g.scannedAt });
        if (step.do === 'nothing') continue;
        // A refused request is asked again at most every 15 minutes.
        if (r.lastAt && r.lastCode && r.lastCode !== 'container_not_present' && now.getTime() - r.lastAt.getTime() < 15 * 60_000) continue;
        const actor = await this.actors.contextFor(r.createdById, r.tenantId ?? '', r.customerId);
        if (!actor) { await note('author_inactive', 'Whoever set this rule is no longer active or no longer reaches this customer; nothing is asked for.'); continue; }
        const reason = `Scheduled by this container's rule (window ${w.key})`;
        if (step.do === 'scan') {
          const t = await this.ctScan(actor, g.id, { reason }, null);
          await this.prisma.pveCtPolicy.update({ where: { id: r.id }, data: { scanKey: w.key, scanJobId: t.jobId, lastCode: null, lastMessage: null, lastAt: now } });
        } else {
          const ups = ((g.scan as { updates?: { name: string; arch: string; candidate: string; kernel: boolean; held: boolean }[] } | null)?.updates ?? []);
          const names = [...new Set(ctPreviewPackages(pol.data, ups).map((x) => x.name))];
          if (!names.length) { await this.prisma.pveCtPolicy.update({ where: { id: r.id }, data: { previewKey: w.key, lastCode: 'nothing_to_preview', lastMessage: 'The window\'s scan lists no update the rule names.', lastAt: now } }); continue; }
          const t = await this.ctPreview(actor, g.id, { reason, names }, null);
          await this.prisma.pveCtPolicy.update({ where: { id: r.id }, data: { previewKey: w.key, previewJobId: t.jobId, lastCode: null, lastMessage: null, lastAt: now } });
        }
      } catch (e) {
        const body = (e as { getResponse?: () => unknown }).getResponse?.() as { code?: string; message?: string } | undefined;
        await note((body?.code ?? 'refused').toString().slice(0, 64), (body?.message ?? (e as Error).message ?? 'Refused.').toString());
      }
    }
  }

  /** Why a snapshot of this guest cannot be asked for now, or null. Any live guest on a node with a worker: a VM or a container, Method A or B. */
  private async snapshotRefusalOf(g: PveGuest, nodeEndpointId: string | null): Promise<{ code: string; message: string } | null> {
    if (g.retiredAt) return { code: 'GUEST_REPLACED', message: `This guest identity was retired (${g.retiredReason ?? 'replaced'}); use the current one.` };
    if (g.missingSince) return { code: 'GUEST_MISSING', message: 'The latest discovery no longer lists this guest.' };
    if (!nodeEndpointId) return { code: 'NODE_HAS_NO_WORKER', message: `Its node, ${g.node}, has no Linux management worker that has discovered itself.` };
    if (g.template) return { code: 'GUEST_TEMPLATE', message: 'A template is not snapshotted before patching: it is never patched.' };
    if (g.lock) return { code: 'GUEST_LOCKED', message: `The guest is locked (${g.lock}): a backup, snapshot or migration holds it.` };
    const r = await this.prisma.pveRollout.findFirst({ where: { clusterId: g.clusterId, state: { in: [...ACTIVE_ROLLOUT] } }, select: { policy: true, current: true } });
    if (r && ((r.policy as { order?: string[] }).order ?? [])[r.current] === g.node) return { code: 'NODE_IN_MAINTENANCE', message: `Its node, ${g.node}, is under maintenance: its guests may be moving.` };
    const inFlight = await this.prisma.pveSnapshot.findFirst({ where: { guestId: g.id, status: 'requested' }, select: { id: true } });
    if (inFlight) return { code: 'SNAPSHOT_IN_FLIGHT', message: 'A snapshot of this guest is already waiting or running.' };
    // 0.305.2 (pm.pve-snapshot-space-check): each of the guest's storages and thin pools keeps 15% free, read from its
    // own node's discovery (only that one reads its guests' volumes and its thin pools); not known refuses.
    const c = await this.prisma.pveCluster.findUnique({ where: { id: g.clusterId }, select: { discovery: true, discoveredAt: true } });
    const pd = c ? PveDiscovery.safeParse(c.discovery) : null;
    const d = c && pd?.success && pd.data.node === g.node && Date.now() - c.discoveredAt.getTime() <= DISCOVERY_MAX_AGE_MINUTES * 60_000 ? pd.data : null;
    if (!d) return { code: 'SNAPSHOT_SPACE_UNKNOWN', message: `The latest discovery is not ${g.node}'s own, or is more than ${DISCOVERY_MAX_AGE_MINUTES / 60} hours old, so the guest's storage space is not known: discover on ${g.node} and ask again.` };
    const fact = (d.guests ?? []).find((x) => x.kind === g.kind && x.vmid === g.vmid);
    const sr = snapshotSpaceRefusal(d.space, fact?.detail?.storages, fact?.detail?.pathVolumes ?? 0, `${g.kind} ${g.vmid}`);
    if (sr) return { code: sr.code.toUpperCase(), message: `A snapshot fills the guest's storage, and a full thin pool stops every guest on it: ${sr.message}.` };
    return null;
  }

  /** linux.pve.snapshot@1 of one guest on the node that hosts it. Named rem0te-g<generation>-<n>; never a rollback, a deletion or a restore. */
  async snapshot(actor: ActorContext, guestId: string, raw: unknown, freshMethod: string | null) {
    const b = parse(Reason, raw);
    const first = await this.guestFor(actor, guestId);
    await this.syncSnapshots(first.g.clusterId);
    const { g, nodeEndpointId } = await this.guestFor(actor, guestId);
    const why = await this.snapshotRefusalOf(g, nodeEndpointId);
    if (why) throw new ConflictException(why);
    const ep = await this.nodeEndpoint(actor, nodeEndpointId!);
    const name = `rem0te-g${g.generation}-${(await this.prisma.pveSnapshot.count({ where: { guestId: g.id } })) + 1}`;
    const job = await this.actions.createPlan(actor, { action: LINUX_PVE_SNAPSHOT, endpointIds: [ep.id], params: { node: g.node, kind: g.kind, vmid: String(g.vmid), name }, reason: b.reason, startsInMinutes: 0, windowHours: 4, freshMethod });
    try {
      const row = await this.prisma.$transaction(async (tx) => {
        const x = await tx.pveSnapshot.create({ data: { tenantId: ep.tenantId, customerId: g.customerId, guestId: g.id, endpointId: ep.id, kind: g.kind, vmid: g.vmid, name, status: 'requested', jobId: job.id, requestedById: actor.userId, reason: b.reason } });
        await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_SNAPSHOT_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: g.customerId, resource: 'pve_guest', resourceId: g.id,
          meta: { kind: g.kind, vmid: g.vmid, generation: g.generation, node: g.node, endpointId: ep.id, jobId: job.id, name } }) });
        return x;
      });
      return this.snapshotView(row);
    } catch (e) {
      await this.actions.cancel(actor, job.id).catch(() => undefined);
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'SNAPSHOT_IN_FLIGHT', message: 'A snapshot of this guest is already waiting or running.' });
      throw e;
    }
  }

  /** Apply what the node said to waiting snapshots. Succeeded only when the node's own snapshot list named it. */
  async syncSnapshots(clusterId?: string, now = new Date()) {
    const rows = await this.prisma.pveSnapshot.findMany({ where: { status: 'requested', ...(clusterId ? { guest: { clusterId } } : {}) }, take: 200 });
    for (const x of rows) {
      const target = await this.prisma.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: x.jobId, endpointId: x.endpointId } }, include: { job: { select: { status: true } } } });
      if (!target) continue;
      let status: string | null = null;
      let data: Prisma.PveSnapshotUpdateManyMutationInput = {};
      if (['REJECTED', 'CANCELED', 'EXPIRED'].includes(target.job.status) || target.status === 'CANCELED') status = 'canceled';
      else if (target.result !== null) {
        const r = target.result as { outcome?: string; reason?: string; detail?: string; pve?: unknown };
        const pv = PveResultShape.safeParse(r.pve);
        const sn = pv.success ? pv.data.snapshot ?? null : null;
        // The node's word is believed only about the snapshot this row asked for, at a time not after this server's clock.
        const mine = sn && sn.name === x.name && sn.vmid === String(x.vmid) && sn.kind === x.kind ? sn : null;
        const at = mine ? new Date(Date.parse(mine.takenAt)) : null;
        const takenAt = at && Number.isFinite(at.getTime()) && at.getTime() <= now.getTime() + 10 * 60_000 ? at : null;
        const verified = r.outcome === 'succeeded' && mine?.verified === true && !!takenAt;
        status = verified ? 'succeeded' : r.outcome === 'refused' ? 'refused' : 'failed';
        data = { takenAt, verified, result: { outcome: r.outcome ?? null, reason: r.reason ?? null, detail: r.detail ?? null } as Prisma.InputJsonValue };
      }
      if (!status) continue;
      await this.prisma.$transaction(async (tx) => {
        const u = await tx.pveSnapshot.updateMany({ where: { id: x.id, status: 'requested' }, data: { ...data, status, completedAt: now } });
        if (u.count) await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_SNAPSHOT_RECORDED', tenantId: x.tenantId ?? undefined, customerId: x.customerId, resource: 'pve_guest', resourceId: x.guestId, meta: { name: x.name, kind: x.kind, vmid: x.vmid, jobId: x.jobId, status } }) });
      });
    }
  }

  /** Link (or unlink) a container to the endpoint enrolled inside it (Method A). The Linux approvers' reach. */
  async link(actor: ActorContext, guestId: string, raw: unknown) {
    const b = parse(LinkBody, raw);
    const { g } = await this.guestFor(actor, guestId);
    const why = this.linux.approverRefusal(actor, g.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (g.kind !== 'lxc' || g.retiredAt) throw new ConflictException({ code: 'NOT_A_CONTAINER', message: 'Only a current container is linked to the endpoint inside it.' });
    if (b.endpointId) {
      await this.acl.assertEndpointInScope(actor, b.endpointId, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Computer not found'); });
      const ep = await this.prisma.endpoint.findUnique({ where: { id: b.endpointId }, select: { customerId: true, platform: true } });
      if (!ep || ep.customerId !== g.customerId) throw new NotFoundException('Computer not found');
      if (!isLinuxPlatform(ep.platform)) throw new ConflictException({ code: 'NOT_LINUX', message: 'A container runs Linux: link it to a Linux endpoint.' });
      const inFlight = await this.prisma.pveCtTxn.findFirst({ where: { guestId: g.id, status: 'requested', kind: { in: ['install', 'restart'] } }, select: { id: true } });
      if (inFlight) throw new ConflictException({ code: 'CT_CHANGE_IN_FLIGHT', message: 'An install or restart from its node is in flight: link it after that ends.' });
    }
    await this.prisma.$transaction(async (tx) => {
      await tx.pveGuest.update({ where: { id: g.id }, data: { linkedEndpointId: b.endpointId } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_GUEST_LINKED', actorId: actor.userId, actorIp: actor.ip, tenantId: g.tenantId ?? undefined, customerId: g.customerId, resource: 'pve_guest', resourceId: g.id, meta: { ctid: g.vmid, before: g.linkedEndpointId, after: b.endpointId } }) });
    });
    return this.guest(actor, g.id);
  }

  // ── Results ───────────────────────────────────────────────────────────────

  /** Apply what the node said to waiting container requests (on every read and every minute). */
  async syncTxns(clusterId?: string) {
    const rows = await this.prisma.pveCtTxn.findMany({ where: { status: 'requested', ...(clusterId ? { guest: { clusterId } } : {}) }, take: 200 });
    for (const t of rows) {
      const target = await this.prisma.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: t.jobId, endpointId: t.endpointId } }, include: { job: { select: { status: true } } } });
      if (!target) continue;
      let status: string | null = null;
      let data: Prisma.PveCtTxnUpdateManyMutationInput = {};
      if (['REJECTED', 'CANCELED', 'EXPIRED'].includes(target.job.status) || target.status === 'CANCELED') status = 'canceled';
      else if (target.result !== null) {
        const r = target.result as { outcome?: string; reason?: string; detail?: string; pve?: unknown };
        const pv = PveResultShape.safeParse(r.pve);
        status = r.outcome === 'succeeded' ? 'succeeded' : r.outcome === 'refused' ? 'refused' : 'failed';
        const man = pv.success ? pv.data.packages?.manifest : null;
        const parsed = t.kind === 'preview' && man ? LinuxTxn.safeParse(man) : null;
        if (t.kind === 'preview' && status === 'succeeded' && !parsed?.success) status = 'failed';
        data = {
          result: { outcome: r.outcome ?? null, reason: r.reason ?? null, detail: r.detail ?? null, pve: pv.success ? pv.data : null } as Prisma.InputJsonValue,
          ...(parsed?.success ? { manifest: parsed.data as unknown as Prisma.InputJsonValue, manifestSha256: parsed.data.manifestSha256 } : {}),
        };
      }
      if (!status) continue;
      const u = await this.prisma.pveCtTxn.updateMany({ where: { id: t.id, status: 'requested' }, data: { ...data, status, completedAt: new Date() } });
      // The node found another container under this CTID: the old identity is retired and the CTID starts again with no
      // known identity, which only a signed scan of the container gives it. A forged refusal could only retire, never grant.
      const r = target.result as { reason?: string } | null;
      if (u.count && status === 'refused' && r?.reason === 'ct_identity_changed') await this.retireReplaced(t.guestId, 'the node found another container under this CTID (its fingerprint changed)');
    }
  }

  private async retireReplaced(guestId: string, why: string) {
    const g = await this.prisma.pveGuest.findUnique({ where: { id: guestId } });
    if (!g || g.retiredAt) return;
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.pveGuest.updateMany({ where: { id: g.id, retiredAt: null }, data: { retiredAt: now, retiredReason: why } });
      if (!u.count) return;
      const created = await tx.pveGuest.create({ data: {
        tenantId: g.tenantId, customerId: g.customerId, clusterId: g.clusterId, kind: g.kind, vmid: g.vmid, generation: g.generation + 1, node: g.node, name: g.name, status: g.status,
        template: g.template, lock: g.lock, haState: g.haState, unprivileged: g.unprivileged, ostype: g.ostype, hwaddrs: g.hwaddrs as Prisma.InputJsonValue, lastSeenAt: g.lastSeenAt,
      } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_GUEST_REPLACED', tenantId: g.tenantId ?? undefined, customerId: g.customerId, resource: 'pve_guest', resourceId: created.id, meta: { kind: g.kind, vmid: g.vmid, retired: g.id, generation: created.generation, why } }) });
    });
  }
}

/** The enrolment identity a manifest names, from the node endpoint's own enrolment (null when unknown). */
function identityDigestOf(ep: { rustdeskNode?: { agentSecretHash: string | null; enrolmentSecretSha256?: string | null } | null }): string | null {
  const n = ep.rustdeskNode;
  return n?.agentSecretHash ? identityDigest(n.agentSecretHash, n.enrolmentSecretSha256 ?? null) : null;
}

export { CTID_RE };
