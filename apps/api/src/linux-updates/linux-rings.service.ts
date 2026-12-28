import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type PatchDeployment } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { isLinuxPlatform } from '../common/platform';
import { evaluateLinuxRingGate, type LinuxGate, type LinuxGateDevice } from '../actions/patch-policy';
import { LINUX_HEALTH_CHECK, LINUX_REBOOT, LINUX_SERVICES_RESTART } from '../actions/catalog';
import { LinuxUpdatesService } from './linux-updates.service';
import { LINUX_INSTALL_ACTION } from './linux-reboot';
import {
  CreateLinuxDeployment, LINUX_RINGS_SCHEMA, LinuxRingSettings, healthVerdict, installVerification, maintenanceSlots, manifestGroups, ringName,
  type ManifestDevice, type SlotDevice,
} from './linux-rings';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const ReasonDto = z.object({ reason: z.string().trim().min(3).max(300) }).strict();
const LIVE: ('AWAITING_APPROVAL' | 'APPROVED' | 'DISPATCHED')[] = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'];
/** The plans that put a computer "in maintenance". */
const MAINTENANCE_ACTIONS = [LINUX_INSTALL_ACTION, LINUX_REBOOT.id, LINUX_SERVICES_RESTART.id];

type Ring = { endpointIds: string[] };
type EvDevice = LinuxGateDevice & { inMaintenance: boolean; installPending: boolean };

/**
 * Linux deployment rings (0.261, §263, pm.linux-rings): PatchDeployment rows
 * with platform 'linux'. The Windows deployment routes never read one
 * (PatchingService.scoped and list filter on the platform), and these routes
 * read only those. Gate: patch-policy.ts evaluateLinuxRingGate. Slots and
 * manifests: linux-rings.ts.
 */
@Injectable()
export class LinuxRingsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly linux: LinuxUpdatesService,
  ) {}

  private bad(code: string, message: string): never { throw new BadRequestException({ code, message }); }

  private settingsOf(d: PatchDeployment): LinuxRingSettings {
    const s = LinuxRingSettings.safeParse(d.linux);
    if (!s.success) throw new ConflictException({ code: 'DEPLOYMENT_UNREADABLE', message: 'This Linux deployment\'s ring settings do not read; nothing is opened or advanced under it.' });
    return s.data;
  }

  private async scoped(actor: ActorContext, id: string): Promise<PatchDeployment> {
    const d = ID_RE.test(id) ? await this.prisma.patchDeployment.findUnique({ where: { id } }) : null;
    if (!d || d.platform !== 'linux') throw new NotFoundException('Deployment not found');
    if (!actor.isPlatformAdmin && actor.businessId !== d.customerId) throw new NotFoundException('Deployment not found');
    for (const r of d.rings as unknown as Ring[]) for (const e of r.endpointIds) await this.acl.assertEndpointInScope(actor, e).catch(() => { throw new NotFoundException('Deployment not found'); });
    return d;
  }

  private manageRefusal(actor: ActorContext, d: { customerId: string; createdById?: string }): string | null {
    if (actor.machine) return 'An API key does not manage deployments.';
    return this.linux.approverRefusal(actor, d.customerId, null);
  }

  async list(actor: ActorContext, businessId: string) {
    if (!ID_RE.test(businessId)) this.bad('INVALID_REQUEST', 'businessId is required');
    await this.acl.assertBusinessInScope(actor, businessId);
    const rows = await this.prisma.patchDeployment.findMany({ where: { customerId: businessId, platform: 'linux' }, orderBy: { createdAt: 'desc' }, take: 50 });
    const out = [];
    for (const d of rows) {
      try { await this.scoped(actor, d.id); } catch { continue; }
      const s = LinuxRingSettings.safeParse(d.linux);
      const opened = s.success ? s.data.ringsOpenedAt.filter(Boolean).length : 0;
      out.push({ id: d.id, name: d.name, status: d.status, pausedReason: d.pausedReason, rings: (d.rings as unknown as Ring[]).map((r) => r.endpointIds.length), opened, createdAt: d.createdAt });
    }
    return out;
  }

  async create(actor: ActorContext, raw: unknown) {
    const p = CreateLinuxDeployment.safeParse(raw);
    if (!p.success) this.bad('INVALID_REQUEST', p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const dto = p.data;
    await this.acl.assertBusinessInScope(actor, dto.businessId);
    const why = this.manageRefusal(actor, { customerId: dto.businessId });
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const ids = dto.rings.flatMap((r) => r.endpointIds);
    for (const e of ids) await this.acl.assertEndpointInScope(actor, e, CAP.COMPUTERS_VIEW);
    const eps = await this.prisma.endpoint.findMany({ where: { id: { in: ids } }, select: { id: true, customerId: true, platform: true, status: true, hostname: true, name: true } });
    const byId = new Map(eps.map((e) => [e.id, e]));
    for (const e of ids) {
      const ep = byId.get(e);
      if (!ep || ep.customerId !== dto.businessId || ep.status === 'ARCHIVED') throw new BadRequestException({ code: 'BAD_TARGETS', message: `${e}: not a device of this customer.` });
      if (!isLinuxPlatform(ep.platform)) throw new BadRequestException({ code: 'BAD_TARGETS', message: `${ep.hostname ?? ep.name}: not a Linux device. A Linux deployment names Linux devices only.` });
    }
    const now = new Date();
    const linux: LinuxRingSettings = {
      schema: LINUX_RINGS_SCHEMA, kinds: dto.rings.map((r) => ({ kind: r.kind, name: r.name })), siteConcurrency: dto.siteConcurrency,
      redundancyGroups: dto.redundancyGroups, requireHealthCheck: dto.requireHealthCheck,
      ringsOpenedAt: dto.rings.map((_, i) => (i === 0 ? now.toISOString() : null)),
    };
    const cust = await this.prisma.customer.findUnique({ where: { id: dto.businessId }, select: { tenantId: true } });
    const d = await this.prisma.$transaction(async (tx) => {
      const row = await tx.patchDeployment.create({ data: {
        tenantId: cust?.tenantId ?? null, customerId: dto.businessId, name: dto.name, updates: [], rings: dto.rings.map((r) => ({ endpointIds: r.endpointIds })),
        staging: dto.rings[0].kind === 'canary' ? 'canary' : 'none', soakHours: dto.soakHours, failureThreshold: dto.failureThreshold, windowHours: 8, reboot: 'never',
        createdById: actor.userId, platform: 'linux', linux: linux as unknown as Prisma.InputJsonValue,
      } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PATCH_DEPLOYMENT_CREATED', actorId: actor.userId, actorIp: actor.ip, tenantId: cust?.tenantId ?? undefined, customerId: dto.businessId, resource: 'patch_deployment', resourceId: row.id, meta: { platform: 'linux', name: dto.name, rings: dto.rings.map((r) => ({ kind: r.kind, devices: r.endpointIds.length })), soakHours: dto.soakHours, failureThreshold: dto.failureThreshold, siteConcurrency: dto.siteConcurrency, redundancyGroups: dto.redundancyGroups.length, requireHealthCheck: dto.requireHealthCheck } }) });
      return row;
    });
    return this.detail(actor, d.id);
  }

  /** Each ring device's evidence, the latest of each kind since the ring opened. */
  private async evidence(endpointIds: string[], since: Date | null): Promise<Map<string, EvDevice>> {
    const out = new Map<string, EvDevice>();
    if (!endpointIds.length) return out;
    const [installs, healths, invs, live, reboots] = await Promise.all([
      since ? this.prisma.actionTarget.findMany({ where: { endpointId: { in: endpointIds }, job: { actionId: LINUX_INSTALL_ACTION }, createdAt: { gte: since } }, orderBy: { createdAt: 'desc' }, select: { endpointId: true, outcome: true, result: true, resultAt: true, status: true } }) : Promise.resolve([] as { endpointId: string; outcome: string | null; result: Prisma.JsonValue; resultAt: Date | null; status: string }[]),
      this.prisma.actionTarget.findMany({ where: { endpointId: { in: endpointIds }, job: { actionId: LINUX_HEALTH_CHECK.id }, resultAt: { not: null } }, orderBy: { resultAt: 'desc' }, select: { endpointId: true, outcome: true, result: true, resultAt: true } }),
      this.prisma.linuxUpdateInventory.findMany({ where: { endpointId: { in: endpointIds }, source: 'worker_signed' }, select: { endpointId: true, scannedAt: true, scanOk: true } }),
      this.prisma.actionTarget.findMany({ where: { endpointId: { in: endpointIds }, result: { equals: Prisma.DbNull }, status: { in: ['PENDING', 'DISPATCHED'] }, job: { actionId: { in: MAINTENANCE_ACTIONS }, status: { in: LIVE } } }, select: { endpointId: true } }),
      this.prisma.linuxReboot.findMany({ where: { endpointId: { in: endpointIds }, state: { in: ['requested', 'scheduled'] } }, select: { endpointId: true } }),
    ]);
    const busy = new Set([...live.map((x) => x.endpointId), ...reboots.map((x) => x.endpointId)]);
    for (const e of endpointIds) {
      const i = installs.find((x) => x.endpointId === e && x.resultAt);
      const pending = installs.some((x) => x.endpointId === e && !x.resultAt);
      const h = healths.find((x) => x.endpointId === e);
      const s = invs.find((x) => x.endpointId === e);
      out.set(e, {
        endpointId: e,
        install: i ? { at: i.resultAt!, outcome: i.outcome, verified: installVerification(i.result) } : null,
        scan: s ? { at: s.scannedAt, ok: s.scanOk } : null,
        health: h ? { at: h.resultAt!, ok: healthVerdict(h.outcome, h.result) } : null,
        inMaintenance: busy.has(e), installPending: pending,
      });
    }
    return out;
  }

  /** Every ring's gate now, and each ring device's evidence. */
  private async gatesOf(d: PatchDeployment, s: LinuxRingSettings, now: Date): Promise<{ gates: LinuxGate[]; ev: Map<string, EvDevice> }> {
    const rings = d.rings as unknown as Ring[];
    const gates: LinuxGate[] = [];
    const ev = new Map<string, EvDevice>();
    for (let i = 0; i < rings.length; i++) {
      const at = s.ringsOpenedAt[i] ? new Date(s.ringsOpenedAt[i]!) : null;
      const m = await this.evidence(rings[i].endpointIds, at);
      for (const [k, v] of m) ev.set(k, v);
      gates.push(evaluateLinuxRingGate({ ring: i, opened: !!at, devices: rings[i].endpointIds.map((e) => m.get(e)!), failureThreshold: d.failureThreshold, soakHours: d.soakHours, requireHealthCheck: s.requireHealthCheck }, now));
    }
    return { gates, ev };
  }

  /**
   * Applied on every read and, from 0.301 (pm.linux-ring-suspension-sweep),
   * on the patch policy sweep (sweep() below), as the Windows deployment
   * does: too many failures suspend an ACTIVE deployment; the last ring
   * passing completes it. The change is conditional on the row still being
   * ACTIVE, so a read and the sweep landing together change it, and audit
   * it, once. The ring_halted notice is opened (and emailed once) by the
   * Linux notices sweep from the paused row.
   */
  private async applyAutomatic(d: PatchDeployment, gates: LinuxGate[]): Promise<PatchDeployment> {
    if (d.status !== 'ACTIVE') return d;
    const rings = d.rings as unknown as Ring[];
    const tripped = gates.findIndex((g) => g.reason === 'too_many_failures');
    let data: Prisma.PatchDeploymentUpdateManyMutationInput | null = null;
    let meta: Record<string, unknown> = {};
    if (tripped >= 0) {
      const reason = `Suspended automatically: ${gates[tripped].detail}`;
      data = { status: 'PAUSED', pausedReason: reason };
      meta = { platform: 'linux', status: 'PAUSED', automatic: true, ring: tripped, reason };
    } else if (rings.length && gates[rings.length - 1].ok) {
      data = { status: 'COMPLETED' };
      meta = { platform: 'linux', status: 'COMPLETED' };
    }
    if (!data) return d;
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.patchDeployment.updateMany({ where: { id: d.id, status: 'ACTIVE' }, data });
      if (!u.count) return false;
      await tx.activityLog.create({ data: this.audit.entry({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, action: 'PATCH_DEPLOYMENT_UPDATED', resource: 'patch_deployment', resourceId: d.id, meta }) });
      return true;
    });
    return (await this.prisma.patchDeployment.findUnique({ where: { id: d.id } })) ?? d;
  }

  /**
   * 0.301 (pm.linux-ring-suspension-sweep): every ACTIVE Linux deployment's
   * gates, on the patch policy sweep (PatchPolicyService, every
   * PATCH_POLICY_SWEEP_SECONDS), so a deployment past its failure threshold
   * is suspended (and its notice opened) without anyone opening it. Bounded;
   * one deployment's failure never stops the others. Never throws.
   */
  async sweep(now = new Date()): Promise<{ suspended: number; completed: number }> {
    const out = { suspended: 0, completed: 0 };
    const ds = await this.prisma.patchDeployment.findMany({ where: { platform: 'linux', status: 'ACTIVE' }, orderBy: { createdAt: 'asc' }, take: 200 }).catch(() => []);
    for (const d0 of ds) {
      try {
        const s = LinuxRingSettings.safeParse(d0.linux);
        if (!s.success) continue;
        const { gates } = await this.gatesOf(d0, s.data, now);
        const d = await this.applyAutomatic(d0, gates);
        if (d.status === 'PAUSED') out.suspended++; else if (d.status === 'COMPLETED') out.completed++;
      } catch { /* the next pass tries again */ }
    }
    return out;
  }

  async detail(actor: ActorContext, id: string, now = new Date()) {
    let d = await this.scoped(actor, id);
    const s = this.settingsOf(d);
    const rings = d.rings as unknown as Ring[];
    const all = rings.flatMap((r) => r.endpointIds);
    const eps = await this.prisma.endpoint.findMany({ where: { id: { in: all } }, select: { id: true, name: true, hostname: true, siteId: true, site: { select: { name: true } } } });
    const names = new Map(eps.map((e) => [e.id, e.hostname ?? e.name]));
    const { gates, ev } = await this.gatesOf(d, s, now);
    d = await this.applyAutomatic(d, gates);
    const site = new Map(eps.map((e) => [e.id, e.siteId]));
    const slotDevices: SlotDevice[] = all.map((e) => ({ endpointId: e, siteId: site.get(e) ?? null, inMaintenance: !!ev.get(e)?.inMaintenance, done: ev.get(e)?.install?.verified === true }));
    const invs = await this.prisma.linuxUpdateInventory.findMany({ where: { endpointId: { in: all }, source: 'worker_signed' }, select: { endpointId: true, pmKind: true, os: true, arch: true } });
    const pkgs = await this.prisma.linuxPackageUpdate.findMany({ where: { endpointId: { in: all }, source: 'worker_signed' }, select: { endpointId: true, name: true, arch: true, installed: true, candidate: true, repo: true, kernel: true, security: true }, take: 20_000 });
    const next = s.ringsOpenedAt.findIndex((x) => !x);
    const mayManage = !this.manageRefusal(actor, d);
    return {
      id: d.id, name: d.name, status: d.status, pausedReason: d.pausedReason, soakHours: d.soakHours, failureThreshold: d.failureThreshold,
      siteConcurrency: s.siteConcurrency, redundancyGroups: s.redundancyGroups.map((g) => ({ name: g.name, devices: g.endpointIds.map((e) => ({ endpointId: e, name: names.get(e) ?? e })) })),
      requireHealthCheck: s.requireHealthCheck, createdAt: d.createdAt,
      rings: rings.map((r, i) => {
        const g = gates[i];
        const opened = s.ringsOpenedAt[i];
        const slots = opened && d.status === 'ACTIVE' ? new Map(maintenanceSlots(slotDevices, r.endpointIds, s.siteConcurrency, s.redundancyGroups, names).map((x) => [x.endpointId, x])) : new Map();
        const devs: ManifestDevice[] = r.endpointIds.map((e) => {
          const inv = invs.find((x) => x.endpointId === e);
          const os = (inv?.os ?? null) as { id?: string; versionId?: string } | null;
          return { endpointId: e, pm: inv?.pmKind ?? null, osId: os?.id ?? null, versionId: os?.versionId ?? null, arch: inv?.arch ?? null, packages: pkgs.filter((p) => p.endpointId === e) };
        });
        return {
          index: i, kind: s.kinds[i].kind, name: ringName(s.kinds[i], i), openedAt: opened,
          gate: { ok: g.ok, reason: g.reason, detail: g.detail, until: g.until ?? null },
          progress: { devices: r.endpointIds.length, verified: r.endpointIds.filter((e) => ev.get(e)?.install?.verified === true).length, failed: g.failed.length, unknown: g.unknown.length, inMaintenance: r.endpointIds.filter((e) => ev.get(e)?.inMaintenance).length },
          devices: r.endpointIds.map((e) => {
            const x = ev.get(e)!;
            const slot = slots.get(e);
            return {
              endpointId: e, name: names.get(e) ?? e, site: eps.find((p) => p.id === e)?.site?.name ?? null,
              install: x.install ? { at: x.install.at.toISOString(), outcome: x.install.outcome, verified: x.install.verified } : null,
              installPending: x.installPending, scanAt: x.scan?.at.toISOString() ?? null, scanOk: x.scan?.ok ?? null,
              health: x.health ? { at: x.health.at.toISOString(), ok: x.health.ok } : null,
              state: g.failed.includes(e) ? 'failed' : g.unknown.includes(e) ? 'unknown' : x.install?.verified === true ? 'verified' : x.inMaintenance ? 'in_maintenance' : 'waiting',
              mayStart: slot ? slot.may : false, waitReason: slot ? slot.why : opened ? (d.status === 'ACTIVE' ? null : `The deployment is ${d.status.toLowerCase()}.`) : 'This ring is not open yet.',
            };
          }),
          manifests: manifestGroups(devs).map((m) => ({ ...m, endpointIds: m.endpointIds.map((e) => ({ endpointId: e, name: names.get(e) ?? e })), packages: m.packages.slice(0, 300), more: Math.max(0, m.packages.length - 300) })),
        };
      }),
      next: next < 0 ? null : { ring: next, may: d.status === 'ACTIVE' && next > 0 && gates[next - 1].ok, why: d.status !== 'ACTIVE' ? `The deployment is ${d.status.toLowerCase()}.` : next > 0 && !gates[next - 1].ok ? gates[next - 1].detail : null },
      may: { manage: mayManage },
    };
  }

  /** Open the next ring, if the one before it passed its gate. */
  async advance(actor: ActorContext, id: string, now = new Date()) {
    const d0 = await this.scoped(actor, id);
    const why = this.manageRefusal(actor, d0);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const view = await this.detail(actor, id, now);
    if (!view.next) throw new ConflictException({ code: 'NO_NEXT_RING', message: 'Every ring is open already.' });
    if (!view.next.may) throw new ConflictException({ code: 'GATE_NOT_PASSED', message: view.next.why ?? 'The previous ring has not passed.' });
    const d = await this.prisma.patchDeployment.findUnique({ where: { id } });
    const s = this.settingsOf(d!);
    if (s.ringsOpenedAt[view.next.ring]) throw new ConflictException({ code: 'NO_NEXT_RING', message: 'That ring was opened at the same moment.' });
    s.ringsOpenedAt[view.next.ring] = now.toISOString();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.patchDeployment.updateMany({ where: { id, status: 'ACTIVE', linux: { equals: d!.linux as Prisma.InputJsonValue } }, data: { linux: s as unknown as Prisma.InputJsonValue } });
      if (!u.count) throw new ConflictException({ code: 'DEPLOYMENT_CHANGED', message: 'The deployment changed at the same moment. Reload.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PATCH_DEPLOYMENT_UPDATED', actorId: actor.userId, actorIp: actor.ip, tenantId: d!.tenantId ?? undefined, customerId: d!.customerId, resource: 'patch_deployment', resourceId: id, meta: { platform: 'linux', ringOpened: view.next!.ring } }) });
    });
    return this.detail(actor, id, now);
  }

  async setStatus(actor: ActorContext, id: string, to: 'pause' | 'resume' | 'cancel', raw: unknown) {
    const dto = ReasonDto.safeParse(raw ?? {});
    if (!dto.success) this.bad('INVALID_REQUEST', 'A reason of 3 to 300 characters is required.');
    const d = await this.scoped(actor, id);
    const why = this.manageRefusal(actor, d);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const from = { pause: ['ACTIVE'], resume: ['PAUSED'], cancel: ['ACTIVE', 'PAUSED'] }[to] as ('ACTIVE' | 'PAUSED')[];
    if (!from.includes(d.status as 'ACTIVE' | 'PAUSED')) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: `The deployment is ${d.status.toLowerCase()}.` });
    const status = ({ pause: 'PAUSED', resume: 'ACTIVE', cancel: 'CANCELED' } as const)[to];
    // Canceling stops the deployment holding its computers (mayStart); plans already asked for run to their own result.
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.patchDeployment.updateMany({ where: { id, status: { in: from } }, data: { status, pausedReason: to === 'pause' ? dto.data!.reason : to === 'resume' ? null : d.pausedReason } });
      if (!u.count) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: 'The deployment changed at the same moment. Reload.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PATCH_DEPLOYMENT_UPDATED', actorId: actor.userId, actorIp: actor.ip, tenantId: d.tenantId ?? undefined, customerId: d.customerId, resource: 'patch_deployment', resourceId: id, meta: { platform: 'linux', status, reason: dto.data!.reason } }) });
    });
    // A ring still over its threshold suspends it again on the next read: resuming does not promote past a failure.
    return this.detail(actor, id);
  }

  /**
   * Whether this computer may start maintenance now under any active Linux
   * deployment that names it: its ring open, the deployment not paused, its
   * site under its limit and no member of its redundancy group in
   * maintenance. Null when it may (or no deployment names it).
   */
  async mayStart(endpointId: string): Promise<string | null> {
    const ds = await this.prisma.patchDeployment.findMany({ where: { platform: 'linux', status: { in: ['ACTIVE', 'PAUSED'] } }, take: 200 });
    for (const d of ds) {
      const rings = d.rings as unknown as Ring[];
      const ri = rings.findIndex((r) => r.endpointIds.includes(endpointId));
      if (ri < 0) continue;
      const s = LinuxRingSettings.safeParse(d.linux);
      if (!s.success) return `Deployment ${d.name}'s ring settings do not read.`;
      if (d.status === 'PAUSED') return `Deployment ${d.name} is paused${d.pausedReason ? `: ${d.pausedReason}` : ''}.`;
      if (!s.data.ringsOpenedAt[ri]) return `Deployment ${d.name}: its ring ${ri} is not open yet.`;
      const all = rings.flatMap((r) => r.endpointIds);
      const ev = await this.evidence(all, null);
      const sites = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: all } }, select: { id: true, siteId: true } })).map((e) => [e.id, e.siteId]));
      const [slot] = maintenanceSlots(all.map((e) => ({ endpointId: e, siteId: sites.get(e) ?? null, inMaintenance: !!ev.get(e)?.inMaintenance, done: false })), [endpointId], s.data.siteConcurrency, s.data.redundancyGroups);
      if (!slot.may && slot.why !== 'In maintenance now.') return `Deployment ${d.name}: ${slot.why}`;
    }
    return null;
  }
}
