import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Prisma, type MonitorAlert, type NetworkMonitor } from '@prisma/client';
import { lookup } from 'dns/promises';
import { isIP } from 'net';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringService } from '../monitoring/monitoring.service';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { evidence, recovery } from '../monitoring/evidence';
import { openSecret, sealSecret } from '../common/secret-box';
import { assertFresh } from '../security-controls/review';
import { isWindowsPlatform } from '../common/platform';
import { agentTooOld, catalogEntry, parseDiagnosticParams, PICKUP_TTL_MINUTES, RUN_TTL_MINUTES, TCP_TIMEOUTS } from '../diagnostics-catalog/catalog';
import { checkAllowlist, judgeAddresses } from './net-guard';
import { httpProbe, pingProbe, snmpProbe, tcpProbe, type HttpCheck, type ProbeResult, type SnmpCheck } from './probes';
import type { SnmpConfig } from './snmp';
import {
  agentTimeoutSeconds, ALERT_KIND, alertTitle, AllowlistInput, CreateInput, dedupKeyOf, fromAgentTcp, LIMITS, PatchInput, ruleKeyOf, shapeMonitor, step,
  type HttpParams, type Kind, type Secrets, type SnmpParams, type Source,
} from './network-monitor';

const PURPOSE = 'rem0te-network-monitor-secret-v1' as const;
const SETTINGS_ID = 'global';
/** A staged agent run past pickup and run time is given up on (unknown, never down). */
const AGENT_GIVE_UP_MS = (PICKUP_TTL_MINUTES + RUN_TTL_MINUTES.seconds + 1) * 60_000;
const OPEN_RUN = ['REQUESTED', 'DELIVERED', 'RUNNING'];
/** Finished agent runs kept per monitor. */
const RUNS_KEPT = 10;

/** JSON with object keys sorted, so two equal values compare equal whatever order they were stored in. */
function canon(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(',')}}`;
  return JSON.stringify(v ?? null);
}
const bad = (reason: string) => new BadRequestException({ code: 'INVALID_NETWORK_MONITOR', message: reason });

/**
 * 0.270 (§273, mon.snmp-network): basic network monitors.
 *
 *   console  list, create, change, delete, "check now" (which only moves the
 *            next check to now: the request itself never probes anything), and
 *            the Platform Admin's server allowlist;
 *   sweep    every NETWORK_MONITOR_TICK_SECONDS (default 15): due server
 *            checks, at most LIMITS.perTick a tick and LIMITS.concurrency at
 *            once, each claimed by a compare-and-set on nextRunAt so a second
 *            API process never probes the same monitor twice; due agent checks
 *            staged as tcp_port diagnostic runs; finished agent runs read.
 *            NETWORK_MONITOR_SWEEP=off stops it in a process — a test switch:
 *            never in production, where no network monitor would ever be
 *            checked again;
 *   alerts   a monitor's failure is a MonitorAlert (kind NETWORK_MONITOR, its
 *            customer, no computer), raised and resolved here and notified,
 *            held by maintenance windows and escalated by MonitoringService's
 *            own notification pass, exactly like any other alert.
 *
 * Secrets (an SNMP community, v3 passphrases) are sealed on save, opened only
 * in `probeServer` immediately before the GET, and never returned, logged,
 * audited or put in an alert.
 */
@Injectable()
export class NetworkMonitorsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('NetworkMonitors');
  private readonly encKey: string | undefined;
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly mon: MonitoringService,
    private readonly monAdmin: MonitoringAdminService,
    config: ConfigService,
  ) {
    this.encKey = config.get<string>('ENCRYPTION_KEY');
  }

  onModuleInit() {
    if (process.env.NETWORK_MONITOR_SWEEP === 'off') return;
    const every = Math.max(1, Number(process.env.NETWORK_MONITOR_TICK_SECONDS) || 15) * 1000;
    this.timer = setInterval(() => { void this.tick(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── Who ───────────────────────────────────────────────────────────────────

  /**
   * Reading a customer's network monitors: whoever may configure its
   * monitoring, or sees its alerts over the whole customer (a network alert
   * has no computer, so an alert grant limited to computers never reaches
   * one). Returns whether they may configure.
   */
  private readable(a: ActorContext, customerId: string): { configure: boolean } {
    try { this.monAdmin.assertConfigure(a, customerId); return { configure: true }; } catch { /* fall through to the alert reader */ }
    const s = this.monAdmin.alertScope(a, customerId);
    if (s.scope !== customerId || s.endpointIds !== null || s.endpointVisible) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Network monitors are shown to people who see the whole customer\'s alerts or configure its monitoring.' });
    return { configure: false };
  }

  private async load(a: ActorContext, id: string): Promise<NetworkMonitor> {
    const m = typeof id === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(id) ? await this.prisma.networkMonitor.findUnique({ where: { id } }) : null;
    if (!m) throw new NotFoundException({ code: 'NOT_FOUND', message: 'Network monitor not found.' });
    try { this.monAdmin.assertConfigure(a, m.customerId); } catch { throw new NotFoundException({ code: 'NOT_FOUND', message: 'Network monitor not found.' }); }
    return m;
  }

  // ── Views ─────────────────────────────────────────────────────────────────

  /** What the API returns: never secretEnc, never a secret; whether one is set. */
  private view(m: NetworkMonitor & { agentEndpoint?: { id: string; name: string } | null; site?: { id: string; name: string } | null; dependents?: { endpointId: string }[] }, openAlertId: string | null) {
    return {
      id: m.id, businessId: m.customerId, name: m.name, kind: m.kind, probe: m.probe,
      // 0.286 (§293): where the checked device sits, and the computers whose offline alerts group under this monitor's.
      siteId: m.siteId, site: m.site ? { id: m.site.id, name: m.site.name } : null,
      dependentEndpointIds: (m.dependents ?? []).map((d) => d.endpointId).sort(),
      agentEndpointId: m.agentEndpointId, agent: m.agentEndpoint ? { id: m.agentEndpoint.id, name: m.agentEndpoint.name } : null,
      host: m.host, port: m.port, params: m.params, secretSet: !!m.secretEnc,
      intervalSeconds: m.intervalSeconds, timeoutMs: m.timeoutMs, failuresBeforeAlert: m.failuresBeforeAlert, severity: m.severity, enabled: m.enabled,
      ruleKey: ruleKeyOf(m.id),
      state: {
        status: m.lastStatus, reason: m.lastReason, checkedAt: m.lastCheckedAt, latencyMs: m.lastLatencyMs, detail: m.lastDetail,
        consecutiveFailures: m.consecutiveFailures, consecutiveOk: m.consecutiveOk, nextRunAt: m.nextRunAt, waitingForAgent: !!m.pendingRunId,
      },
      openAlertId, createdAt: m.createdAt, updatedAt: m.updatedAt,
    };
  }

  async list(a: ActorContext, businessId: string | undefined) {
    const customerId = this.acl.resolveScope(a, businessId ?? null);
    if (!customerId) throw bad('Choose a customer.');
    const may = this.readable(a, customerId);
    const rows = await this.prisma.networkMonitor.findMany({ where: { customerId }, orderBy: { name: 'asc' }, include: { agentEndpoint: { select: { id: true, name: true } }, site: { select: { id: true, name: true } }, dependents: { select: { endpointId: true } } } });
    const open = rows.length ? await this.prisma.monitorAlert.findMany({ where: { dedupKey: { in: rows.map((r) => dedupKeyOf(r.id)) }, state: { not: 'RESOLVED' } }, select: { id: true, dedupKey: true } }) : [];
    const byKey = new Map(open.map((o) => [o.dedupKey, o.id]));
    return {
      monitors: rows.map((r) => this.view(r, byKey.get(dedupKeyOf(r.id)) ?? null)),
      may,
      limits: { perCustomer: LIMITS.perCustomer, agentPerCustomer: LIMITS.agentPerCustomer, serverIntervalMin: LIMITS.serverIntervalMin, agentIntervalMin: LIMITS.agentIntervalMin, intervalMax: LIMITS.intervalMax, oids: LIMITS.oids },
      // Agent candidates only for someone who may configure: the customer's bound Windows computers they can see.
      agents: may.configure ? await this.agentCandidates(a, customerId) : [],
      // 0.286 (§293): the sites and computers a monitor may be placed at and depended on by, for someone who may configure.
      placement: may.configure ? await this.placementCandidates(a, customerId) : null,
    };
  }

  private async placementCandidates(a: ActorContext, customerId: string) {
    const [sites, computers] = await Promise.all([
      this.prisma.site.findMany({ where: { customerId }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 500 }),
      this.prisma.endpoint.findMany({
        where: { AND: [this.acl.endpointVisibilityWhere(a, customerId), { customerId, status: 'ACTIVE' }] },
        select: { id: true, name: true, siteId: true }, orderBy: { name: 'asc' }, take: 1000,
      }),
    ]);
    return { sites, computers, maxDependents: LIMITS.dependents };
  }

  /**
   * 0.286 (§293, mon.netmon-dependencies): the site and dependents a saver
   * asks for, checked: the site is one of the customer's; every dependent is
   * an ACTIVE computer of the same customer that the saver can see, at that
   * site when one is named. Grouping only: nothing is probed because of it.
   */
  private async placement(a: ActorContext, customerId: string, siteId: string | null, dependents: string[]) {
    if (siteId) {
      const site = await this.prisma.site.findFirst({ where: { id: siteId, customerId }, select: { id: true } });
      if (!site) throw bad('siteId: not one of this customer\'s sites.');
    }
    const ids = [...new Set(dependents)];
    if (ids.length > LIMITS.dependents) throw bad(`dependentEndpointIds: at most ${LIMITS.dependents}.`);
    if (ids.length) {
      const found = await this.prisma.endpoint.findMany({
        where: { AND: [this.acl.endpointVisibilityWhere(a, customerId), { id: { in: ids }, customerId, status: 'ACTIVE' }] },
        select: { id: true, siteId: true },
      });
      // The same answer for a computer the saver cannot see as for one that does not exist.
      if (found.length !== ids.length) throw bad('dependentEndpointIds: a computer is not one of this customer\'s active computers you can see.');
      if (siteId && found.some((e) => e.siteId !== siteId)) throw bad('dependentEndpointIds: every dependent must be at the monitor\'s site.');
    }
    return { siteId, dependents: ids.sort() };
  }

  private async setDependents(monitorId: string, customerId: string, ids: string[]) {
    await this.prisma.$transaction([
      this.prisma.networkMonitorDependent.deleteMany({ where: { monitorId, endpointId: { notIn: ids } } }),
      this.prisma.networkMonitorDependent.createMany({ data: ids.map((endpointId) => ({ monitorId, endpointId, customerId })), skipDuplicates: true }),
    ]);
  }

  private async agentCandidates(a: ActorContext, customerId: string) {
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(a, customerId), { customerId, status: 'ACTIVE', rustdeskNode: { agentSecretHash: { not: null } } }] },
      select: { id: true, name: true, platform: true, agentVersion: true, isOnline: true }, orderBy: { name: 'asc' }, take: 500,
    });
    const tcp = catalogEntry('tcp_port')!;
    return rows.filter((r) => isWindowsPlatform(r.platform) && !agentTooOld(tcp, r.agentVersion)).map((r) => ({ id: r.id, name: r.name, isOnline: r.isOnline }));
  }

  // ── Changes ───────────────────────────────────────────────────────────────

  private seal(s: Secrets | null): string | null { return s ? sealSecret(this.encKey, PURPOSE, JSON.stringify(s)) : null; }
  private open(enc: string | null): Secrets | null {
    if (!enc) return null;
    try { return JSON.parse(openSecret(this.encKey, PURPOSE, enc)) as Secrets; } catch { return null; }
  }

  /** An agent computer the saver may make connect: this customer's, bound, Windows, new enough, and reachable by them with computers:connect. */
  private async assertAgent(a: ActorContext, customerId: string, endpointId: string) {
    const ep = await this.acl.assertEndpointCapabilities(a, endpointId, [CAP.COMPUTERS_CONNECT]);
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { id: true, customerId: true, status: true, platform: true, agentVersion: true, accessMode: true, rustdeskNode: { select: { agentSecretHash: true } } } });
    if (!full || full.customerId !== customerId) throw new NotFoundException({ code: 'NOT_FOUND', message: 'Computer not found.' });
    if (!(await this.acl.canReachEndpoint(a, full, undefined, CAP.COMPUTERS_CONNECT))) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'You cannot connect to that computer, so it cannot run checks on your behalf.' });
    if (full.status !== 'ACTIVE') throw bad('That computer is not active.');
    if (!isWindowsPlatform(full.platform)) throw bad('An agent check runs on a Windows computer with the standard or signed agent.');
    if (!full.rustdeskNode?.agentSecretHash) throw new ConflictException({ code: 'AGENT_NOT_BOUND', message: 'That computer has never authenticated with a device secret, so it cannot be asked to run anything.' });
    if (agentTooOld(catalogEntry('tcp_port')!, full.agentVersion)) throw new ConflictException({ code: 'DIAGNOSTIC_NEEDS_NEWER_AGENT', message: 'That computer\'s agent predates the TCP port test (0.76.0).' });
  }

  async create(a: ActorContext, body: unknown) {
    const p = CreateInput.safeParse(body);
    if (!p.success) throw bad(p.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const i = p.data;
    this.monAdmin.assertConfigure(a, i.businessId);
    const customer = await this.prisma.customer.findUnique({ where: { id: i.businessId }, select: { id: true, tenantId: true } });
    if (!customer) throw new NotFoundException({ code: 'NOT_FOUND', message: 'Customer not found.' });
    const s = shapeMonitor({ ...i, agentEndpointId: i.agentEndpointId ?? null, secrets: i.secrets ?? null });
    if (!s.ok) throw bad(s.reason);
    const [total, agents, onEp] = await Promise.all([
      this.prisma.networkMonitor.count({ where: { customerId: customer.id } }),
      this.prisma.networkMonitor.count({ where: { customerId: customer.id, probe: 'AGENT' } }),
      s.shape.agentEndpointId ? this.prisma.networkMonitor.count({ where: { agentEndpointId: s.shape.agentEndpointId } }) : Promise.resolve(0),
    ]);
    if (total >= LIMITS.perCustomer) throw new ConflictException({ code: 'NETWORK_MONITOR_LIMIT', message: `A customer has at most ${LIMITS.perCustomer} network monitors.` });
    if (s.shape.probe === 'AGENT') {
      if (agents >= LIMITS.agentPerCustomer || onEp >= LIMITS.agentPerEndpoint) throw new ConflictException({ code: 'NETWORK_MONITOR_LIMIT', message: `At most ${LIMITS.agentPerCustomer} agent checks per customer and ${LIMITS.agentPerEndpoint} per computer.` });
      await this.assertAgent(a, customer.id, s.shape.agentEndpointId!);
    }
    const place = await this.placement(a, customer.id, i.siteId ?? null, i.dependentEndpointIds ?? []);
    let m: NetworkMonitor;
    try {
      m = await this.prisma.networkMonitor.create({
        data: {
          siteId: place.siteId,
          tenantId: customer.tenantId, customerId: customer.id, name: i.name, kind: s.shape.kind, probe: s.shape.probe, agentEndpointId: s.shape.agentEndpointId,
          host: s.shape.host, port: s.shape.port, params: s.shape.params as Prisma.InputJsonValue, secretEnc: this.seal(s.shape.secrets),
          intervalSeconds: s.shape.intervalSeconds, timeoutMs: s.shape.timeoutMs, failuresBeforeAlert: i.failuresBeforeAlert, severity: i.severity, enabled: i.enabled,
          probeOwnerId: a.userId, createdById: a.userId, nextRunAt: new Date(),
        },
      });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') throw new ConflictException({ code: 'NAME_TAKEN', message: 'This customer already has a network monitor with that name.' });
      throw e;
    }
    if (place.dependents.length) await this.setDependents(m.id, customer.id, place.dependents);
    const hasSecret = m.secretEnc !== null;
    await this.audit.log({
      tenantId: customer.tenantId, customerId: customer.id, actorId: a.userId, actorIp: a.ip, action: 'NETWORK_MONITOR_CREATED', resource: 'network_monitor', resourceId: m.id,
      // What it checks, never a secret: secretSet only says one was given.
      meta: { name: m.name, kind: m.kind, probe: m.probe, host: m.host, port: m.port, agentEndpointId: m.agentEndpointId, intervalSeconds: m.intervalSeconds, secretSet: hasSecret, siteId: m.siteId, dependents: place.dependents.length },
    });
    return this.view({ ...m, agentEndpoint: null, site: null, dependents: place.dependents.map((endpointId) => ({ endpointId })) }, null);
  }

  async update(a: ActorContext, id: string, body: unknown) {
    const m = await this.load(a, id);
    const p = PatchInput.safeParse(body);
    if (!p.success) throw bad(p.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const i = p.data;
    const params = m.params as Record<string, unknown>;
    const merged = {
      kind: m.kind as Kind, probe: m.probe as Source,
      host: i.host ?? m.host, port: i.port !== undefined ? i.port : m.port,
      intervalSeconds: i.intervalSeconds ?? m.intervalSeconds, timeoutMs: i.timeoutMs ?? m.timeoutMs,
      agentEndpointId: i.agentEndpointId !== undefined ? i.agentEndpointId : m.agentEndpointId,
      http: m.kind === 'HTTP' ? (i.http ?? params) : i.http,
      snmp: m.kind === 'SNMP' ? (i.snmp ?? params) : i.snmp,
      secrets: i.secrets ?? null,
    };
    const s = shapeMonitor(merged, this.open(m.secretEnc));
    if (!s.ok) throw bad(s.reason);
    // Whoever saves an agent monitor is who it then runs as, so they must be allowed to.
    if (s.shape.probe === 'AGENT') {
      if (s.shape.agentEndpointId !== m.agentEndpointId) {
        const onEp = await this.prisma.networkMonitor.count({ where: { agentEndpointId: s.shape.agentEndpointId!, id: { not: m.id } } });
        if (onEp >= LIMITS.agentPerEndpoint) throw new ConflictException({ code: 'NETWORK_MONITOR_LIMIT', message: `At most ${LIMITS.agentPerEndpoint} agent checks per computer.` });
      }
      await this.assertAgent(a, m.customerId, s.shape.agentEndpointId!);
    }
    // 0.286 (§293): the placement, checked as a whole whenever either half changes.
    const curDeps = (await this.prisma.networkMonitorDependent.findMany({ where: { monitorId: m.id }, select: { endpointId: true } })).map((d) => d.endpointId).sort();
    const placeChanged = i.siteId !== undefined || i.dependentEndpointIds !== undefined;
    const place = placeChanged
      ? await this.placement(a, m.customerId, i.siteId !== undefined ? i.siteId : m.siteId, i.dependentEndpointIds ?? curDeps)
      : { siteId: m.siteId, dependents: curDeps };
    // jsonb does not keep key order, so params are compared in a canonical form.
    const targetMoved = s.shape.host !== m.host || s.shape.port !== m.port || canon(s.shape.params) !== canon(m.params) || s.shape.agentEndpointId !== m.agentEndpointId || !!i.secrets;
    const enabled = i.enabled ?? m.enabled;
    let u: NetworkMonitor;
    try {
      u = await this.prisma.networkMonitor.update({
        where: { id: m.id },
        data: {
          name: i.name ?? m.name, host: s.shape.host, port: s.shape.port, params: s.shape.params as Prisma.InputJsonValue, secretEnc: this.seal(s.shape.secrets),
          agentEndpointId: s.shape.agentEndpointId, intervalSeconds: s.shape.intervalSeconds, timeoutMs: s.shape.timeoutMs,
          failuresBeforeAlert: i.failuresBeforeAlert ?? m.failuresBeforeAlert, severity: i.severity ?? m.severity, enabled,
          probeOwnerId: a.userId, updatedById: a.userId, siteId: place.siteId,
          // A different target starts again: nothing measured about the old one is carried over.
          ...(targetMoved || (enabled && !m.enabled) ? { lastStatus: null, lastReason: null, lastCheckedAt: null, lastLatencyMs: null, lastDetail: Prisma.DbNull, consecutiveFailures: 0, consecutiveOk: 0, pendingRunId: null, nextRunAt: new Date() } : {}),
        },
      });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') throw new ConflictException({ code: 'NAME_TAKEN', message: 'This customer already has a network monitor with that name.' });
      throw e;
    }
    if (placeChanged) await this.setDependents(m.id, m.customerId, place.dependents);
    if (!enabled) await this.closeAlert(m.id, 'Closed: the network monitor was turned off.');
    else if (targetMoved) await this.closeAlert(m.id, 'Closed: the network monitor now checks something else; it is raised again if the new check fails.');
    await this.audit.log({
      tenantId: m.tenantId ?? undefined, customerId: m.customerId, actorId: a.userId, actorIp: a.ip, action: 'NETWORK_MONITOR_UPDATED', resource: 'network_monitor', resourceId: m.id,
      meta: {
        before: { name: m.name, host: m.host, port: m.port, enabled: m.enabled, agentEndpointId: m.agentEndpointId, intervalSeconds: m.intervalSeconds, severity: m.severity, siteId: m.siteId, dependents: curDeps.length },
        after: { name: u.name, host: u.host, port: u.port, enabled: u.enabled, agentEndpointId: u.agentEndpointId, intervalSeconds: u.intervalSeconds, severity: u.severity, siteId: u.siteId, dependents: place.dependents.length },
        secretsReplaced: !!i.secrets,
      },
    });
    return this.view({ ...u, agentEndpoint: null, site: null, dependents: place.dependents.map((endpointId) => ({ endpointId })) }, null);
  }

  async remove(a: ActorContext, id: string) {
    const m = await this.load(a, id);
    await this.closeAlert(m.id, 'Closed: the network monitor was deleted.');
    await this.prisma.networkMonitor.delete({ where: { id: m.id } });
    await this.audit.log({
      tenantId: m.tenantId ?? undefined, customerId: m.customerId, actorId: a.userId, actorIp: a.ip, action: 'NETWORK_MONITOR_DELETED', resource: 'network_monitor', resourceId: m.id,
      meta: { name: m.name, kind: m.kind, probe: m.probe, host: m.host, port: m.port },
    });
    return { deleted: true };
  }

  /** Check at the next sweep tick. The request itself probes nothing, so it cannot be used to time or reach a target. */
  async checkNow(a: ActorContext, id: string) {
    const m = await this.load(a, id);
    if (!m.enabled) throw new ConflictException({ code: 'NETWORK_MONITOR_DISABLED', message: 'Turn the monitor on first.' });
    if (!m.pendingRunId) await this.prisma.networkMonitor.update({ where: { id: m.id }, data: { nextRunAt: new Date() } });
    return { queued: true, waitingForAgent: !!m.pendingRunId };
  }

  // ── The server allowlist (Platform Admin) ─────────────────────────────────

  async getSettings(a: ActorContext) {
    this.acl.assertPlatformAdmin(a);
    const s = await this.prisma.networkProbeSettings.findUnique({ where: { id: SETTINGS_ID } });
    return { cidrs: s?.allowCidrs ?? [], updatedAt: s?.updatedAt ?? null };
  }

  async setSettings(a: ActorContext, body: unknown, freshMethod: string | null) {
    this.acl.assertPlatformAdmin(a);
    const p = AllowlistInput.safeParse(body);
    if (!p.success) throw bad(p.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
    const c = checkAllowlist(p.data.cidrs);
    if (!c.ok) throw bad(c.reason);
    // 0.270 (owner, 2026-12-23): asks by default; nothing is written without it.
    assertFresh(freshMethod, { action: 'network.allowlist', message: 'Changing the server probe allowlist decides which internal addresses network monitors can make this server reach. Confirm it is you.' });
    const before = await this.prisma.networkProbeSettings.findUnique({ where: { id: SETTINGS_ID } });
    const s = await this.prisma.networkProbeSettings.upsert({ where: { id: SETTINGS_ID }, create: { id: SETTINGS_ID, allowCidrs: c.cidrs, updatedById: a.userId }, update: { allowCidrs: c.cidrs, updatedById: a.userId } });
    await this.audit.log({ actorId: a.userId, actorIp: a.ip, action: 'NETWORK_PROBE_ALLOWLIST_CHANGED', resource: 'network_probe_settings', resourceId: SETTINGS_ID, meta: { before: before?.allowCidrs ?? [], after: s.allowCidrs } });
    return { cidrs: s.allowCidrs, updatedAt: s.updatedAt };
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  async tick(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      await this.collectAgentRuns(now);
      const due = await this.prisma.networkMonitor.findMany({ where: { enabled: true, nextRunAt: { lte: now }, pendingRunId: null }, orderBy: { nextRunAt: 'asc' }, take: LIMITS.perTick });
      const claimed: NetworkMonitor[] = [];
      for (const m of due) {
        // Compare-and-set: a second API process that read the same row gets count 0 and leaves it.
        const n = await this.prisma.networkMonitor.updateMany({ where: { id: m.id, nextRunAt: m.nextRunAt, enabled: true }, data: { nextRunAt: new Date(now.getTime() + m.intervalSeconds * 1000) } });
        if (n.count) claimed.push(m);
      }
      const server = claimed.filter((m) => m.probe === 'SERVER');
      const allow = server.length ? (await this.prisma.networkProbeSettings.findUnique({ where: { id: SETTINGS_ID } }))?.allowCidrs ?? [] : [];
      for (let k = 0; k < server.length; k += LIMITS.concurrency) {
        await Promise.all(server.slice(k, k + LIMITS.concurrency).map(async (m) => {
          try { await this.record(m, await this.probeServer(m, allow), new Date()); } catch (e) { this.logger.warn(`network monitor ${m.id}: ${(e as Error).message}`); }
        }));
      }
      for (const m of claimed.filter((x) => x.probe === 'AGENT')) {
        try { await this.stageAgentRun(m, now); } catch (e) { this.logger.warn(`network monitor ${m.id} (agent): ${(e as Error).message}`); }
      }
    } catch (e) {
      this.logger.error(`network monitor sweep: ${(e as Error).message}`);
    } finally { this.busy = false; }
  }

  /** One server-side check: resolve, judge every address, then probe the judged address only. */
  async probeServer(m: NetworkMonitor, allow: readonly string[]): Promise<ProbeResult> {
    let addresses: string[];
    if (isIP(m.host)) addresses = [m.host];
    else {
      try {
        addresses = await Promise.race([
          lookup(m.host, { all: true, verbatim: true }).then((r) => r.map((x) => x.address)),
          new Promise<never>((_, rej) => setTimeout(() => rej(Object.assign(new Error('dns timeout'), { code: 'ETIMEOUT' })), m.timeoutMs)),
        ]);
      } catch (e) {
        const code = (e as { code?: string }).code;
        return code === 'ENOTFOUND' || code === 'ENODATA'
          ? { status: 'down', reason: 'unresolved', latencyMs: null, detail: {} }
          : { status: 'unknown', reason: 'dns_error', latencyMs: null, detail: { error: code ?? 'error' } };
      }
    }
    const v = judgeAddresses(addresses, allow);
    if (!v.ok) return v.code === 'unresolved' ? { status: 'down', reason: 'unresolved', latencyMs: null, detail: {} } : { status: 'unknown', reason: v.code, latencyMs: null, detail: {} };
    const params = m.params as Record<string, unknown>;
    switch (m.kind) {
      case 'PING': return pingProbe(v.address, m.timeoutMs);
      case 'TCP': return tcpProbe(v.address, m.port!, m.timeoutMs);
      case 'HTTP': {
        const h = params as unknown as HttpParams;
        const c: HttpCheck = { scheme: h.scheme, host: m.host, port: m.port!, path: h.path, statusMin: h.statusMin, statusMax: h.statusMax, keyword: h.keyword ?? null, keywordMode: h.keywordMode, certDays: h.certDays ?? null };
        return httpProbe(v.address, c, m.timeoutMs);
      }
      case 'SNMP': {
        const sp = params as unknown as SnmpParams;
        const sec = this.open(m.secretEnc);
        if (!sec) return { status: 'unknown', reason: 'secret_unreadable', latencyMs: null, detail: {} };
        const cfg: SnmpConfig = sp.version === '2c'
          ? { version: '2c', community: sec.community ?? '' }
          : { version: '3', user: sp.user!, auth: sp.auth!, authKey: sec.authKey ?? '', priv: sp.priv === 'aes128' ? 'aes128' : null, privKey: sp.priv === 'aes128' ? sec.privKey ?? null : null };
        return snmpProbe(v.address, m.port!, cfg, sp.checks as SnmpCheck[], m.timeoutMs);
      }
      default: return { status: 'unknown', reason: 'error', latencyMs: null, detail: {} };
    }
  }

  /** Stage one tcp_port run on the monitor's agent, as the person who last saved the monitor. */
  private async stageAgentRun(m: NetworkMonitor, now: Date) {
    const ep = m.agentEndpointId ? await this.prisma.endpoint.findUnique({ where: { id: m.agentEndpointId }, select: { id: true, tenantId: true, customerId: true, status: true, platform: true, agentVersion: true, rustdeskNode: { select: { agentSecretHash: true } } } }) : null;
    if (!ep || ep.customerId !== m.customerId || ep.status !== 'ACTIVE' || !isWindowsPlatform(ep.platform) || !ep.rustdeskNode?.agentSecretHash || agentTooOld(catalogEntry('tcp_port')!, ep.agentVersion)) {
      await this.record(m, { status: 'unknown', reason: 'agent_missing', latencyMs: null, detail: {} }, now);
      return;
    }
    const params = parseDiagnosticParams('tcp_port', { host: m.host, port: m.port, timeoutSeconds: agentTimeoutSeconds(m.timeoutMs, TCP_TIMEOUTS) });
    if (!params.ok) { await this.record(m, { status: 'unknown', reason: 'error', latencyMs: null, detail: {} }, now); return; }
    const run = await this.prisma.diagnosticRun.create({
      data: {
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, key: 'tcp_port', params: params.params as Prisma.InputJsonValue,
        requestedById: m.probeOwnerId, networkMonitorId: m.id, expiresAt: new Date(now.getTime() + PICKUP_TTL_MINUTES * 60_000),
      },
    });
    await this.prisma.networkMonitor.update({ where: { id: m.id }, data: { pendingRunId: run.id } });
  }

  /** Read every agent run a monitor is waiting for that has finished, failed, expired, or been waited on too long. */
  private async collectAgentRuns(now: Date) {
    const waiting = await this.prisma.networkMonitor.findMany({ where: { pendingRunId: { not: null } }, take: 200 });
    if (!waiting.length) return;
    const runs = await this.prisma.diagnosticRun.findMany({ where: { id: { in: waiting.map((w) => w.pendingRunId!) } } });
    const byId = new Map(runs.map((r) => [r.id, r]));
    for (const m of waiting) {
      const r = byId.get(m.pendingRunId!);
      let res: ProbeResult | null = null;
      if (!r || r.networkMonitorId !== m.id) res = { status: 'unknown', reason: 'agent_error', latencyMs: null, detail: {} };
      else if (r.status === 'COMPLETED') res = fromAgentTcp(r.result);
      else if (r.status === 'FAILED') res = { status: 'unknown', reason: /no longer allowed/.test(r.error ?? '') ? 'not_delivered' : 'agent_error', latencyMs: null, detail: { via: 'agent' } };
      else if (r.status === 'EXPIRED' || (OPEN_RUN.includes(r.status) && now.getTime() - r.requestedAt.getTime() > AGENT_GIVE_UP_MS)) res = { status: 'unknown', reason: 'expired', latencyMs: null, detail: { via: 'agent' } };
      if (!res) continue;
      // Only if the monitor is still waiting for this run (a change in between started it again).
      const n = await this.prisma.networkMonitor.updateMany({ where: { id: m.id, pendingRunId: m.pendingRunId }, data: { pendingRunId: null } });
      if (n.count) await this.record({ ...m, pendingRunId: null }, res, now);
      await this.pruneRuns(m.id);
    }
  }

  /**
   * A monitor's agent runs are its own housekeeping (one every five minutes
   * or more): only its newest RUNS_KEPT are kept; the retention sweep would
   * otherwise hold 90 days of them. A person's runs are never touched.
   */
  private async pruneRuns(monitorId: string) {
    const keep = await this.prisma.diagnosticRun.findMany({ where: { networkMonitorId: monitorId }, orderBy: { requestedAt: 'desc' }, take: RUNS_KEPT, select: { id: true } });
    await this.prisma.diagnosticRun.deleteMany({ where: { networkMonitorId: monitorId, status: { in: ['COMPLETED', 'FAILED', 'EXPIRED'] }, id: { notIn: keep.map((k) => k.id) } } });
  }

  /** Store one check's outcome and move the monitor's alert. */
  async record(m: NetworkMonitor, r: ProbeResult, now: Date) {
    const dedupKey = dedupKeyOf(m.id);
    const open = await this.prisma.monitorAlert.findFirst({ where: { dedupKey, state: { not: 'RESOLVED' } } });
    const s = step({ consecutiveFailures: m.consecutiveFailures, consecutiveOk: m.consecutiveOk }, r.status, m.failuresBeforeAlert, !!open);
    const n = await this.prisma.networkMonitor.updateMany({
      // Unless the monitor was deleted, turned off or pointed elsewhere while this check ran.
      where: { id: m.id, enabled: true, host: m.host, port: m.port, agentEndpointId: m.agentEndpointId },
      data: {
        lastStatus: r.status, lastReason: r.reason.slice(0, 64), lastCheckedAt: now, lastLatencyMs: r.latencyMs, lastDetail: r.detail as Prisma.InputJsonValue,
        consecutiveFailures: s.counts.consecutiveFailures, consecutiveOk: s.counts.consecutiveOk,
      },
    });
    if (!n.count) return;
    if (s.action === 'raise') await this.raise(m, r, now, open);
    // 0.281 (§288): the recovery is the check that answered; its reading is no failure in a row.
    else if (s.action === 'clear' && open) await this.mon.resolve(open, null, 'Cleared: the check answered as expected again.', now, recovery({ by: 'monitor', now, value: 0, basis: 'reading' }));
  }

  private async raise(m: NetworkMonitor, r: ProbeResult, now: Date, open: MonitorAlert | null) {
    const title = alertTitle({ name: m.name, kind: m.kind as Kind, host: m.host, port: m.port }, r);
    // 0.281 (§288): failures in a row against the monitor's threshold; the subject is the monitor's own name.
    const ev = evidence({ metric: 'network.check_failures', value: m.consecutiveFailures + 1, threshold: m.failuresBeforeAlert, unit: 'count', subject: m.name, observedAt: now, source: 'network_check', now });
    const detail = { monitorId: m.id, monitor: m.name, kind: m.kind, probe: m.probe, host: m.host, port: m.port, reason: r.reason, failures: m.consecutiveFailures + 1, ...r.detail, evidence: ev } as Prisma.InputJsonValue;
    if (open) {
      // 0.281 (§288): a check that finished after a newer one changes nothing.
      await this.prisma.monitorAlert.updateMany({ where: { id: open.id, lastSeenAt: { lte: now } }, data: { lastSeenAt: now, title, detail, severity: m.severity, occurrences: { increment: 1 } } });
      return open.id;
    }
    try {
      const a = await this.prisma.monitorAlert.create({
        data: {
          tenantId: m.tenantId, customerId: m.customerId, ruleKey: ruleKeyOf(m.id), kind: ALERT_KIND, dedupKey: dedupKeyOf(m.id),
          severity: m.severity, title, detail, firstSeenAt: now, lastSeenAt: now, notifyFrom: now, nextCheckAt: now,
          events: { create: { type: 'raised', detail: { rule: ruleKeyOf(m.id), networkMonitor: m.id, reason: r.reason } } },
        },
      });
      return a.id;
    } catch (e) {
      // The partial unique index: another process raised it first.
      if ((e as { code?: string }).code !== 'P2002') throw e;
      return null;
    }
  }

  private async closeAlert(id: string, note: string) {
    await this.mon.resolveOpen(dedupKeyOf(id), null, note);
  }
}
