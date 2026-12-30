import { assertAssigned } from '../common/unassigned';
import {
  BadRequestException, ConflictException, ForbiddenException, HttpException, HttpStatus,
  Inject, Injectable, Logger, NotFoundException, Optional,
} from '@nestjs/common';
import { MdmCorrelationService } from '../mdm-correlation/mdm-correlation.service';
import { Prisma, type DiagnosticRun } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, technicianGrantAllows, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import type { Capability } from '../rbac/capabilities';
import { AbuseGuardService } from '../security-controls/abuse-guard.service';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { EndpointInventoryService } from '../endpoint-inventory/endpoint-inventory.service';
import { MonitoringService } from '../monitoring/monitoring.service';
import {
  CATALOG, MAX_AGENT_RESULT_CHARS, MAX_RUNS_PER_DEVICE, MAX_RUNS_PER_USER, PICKUP_TTL_MINUTES,
  RATE_WINDOW_MINUTES, RUNS_PER_HEARTBEAT, RUN_TTL_MINUTES, START_TTL_MINUTES,
  SNAPSHOT_KEYS, agentTooOld, capResult, catalogEntry, isCatalogKey, isSnapshotKey, parseDiagnosticParams, publicCatalog, resultCapFor, sanitizeResult,
  type CatalogEntry, type SnapshotKey,
} from './catalog';
import { interpret, osSupport } from './interpret';
import { SecurityFindingsService } from '../security-center/security-findings.service';
import { baselineInterpretation } from '../security-center/controls';
import {
  SCHEDULED_KEYS, SECURITY_PER_MINUTE, SECURITY_QUIET_CAP_MS, SECURITY_SCAN_KEYS, dueSecurityKeys, isAutomaticKey, isScheduledKey,
  securityQuietUntil, securitySweepEnabled, type ScheduledKey, type SecurityKeyHistory, type SecurityScanKey,
} from './security-schedule';
import {
  Pacer, QUIET_CAP_MS, QUIET_MAX_ENTRIES, WATCH_WINDOW_MS, automaticState, dueKeys, ineligible, isWindows, parseScheduleUpdate, perMinuteFrom,
  quietUntil, scheduleFrom, sweepEnabled, type KeyHistory, type SnapshotSchedule,
} from './snapshot-schedule';

const OPEN = ['REQUESTED', 'DELIVERED', 'RUNNING'] as const;
const DONE = ['COMPLETED', 'FAILED', 'EXPIRED'] as const;
const minutes = (n: number) => n * 60_000;
const SCHEDULE_CACHE_MS = 30_000;
const SCHEDULE_SELECT = {
  snapshotAutoEnabled: true, snapshotProcessMinutes: true, snapshotServiceMinutes: true, snapshotNetworkMinutes: true, snapshotWatchMinutes: true,
} as const;

/**
 * One-click read-only diagnostics: request, deliver on the authenticated
 * heartbeat, record the result. See catalog.ts for why the catalog is closed.
 *
 * Lifecycle: REQUESTED → DELIVERED (handed out on a heartbeat) → RUNNING (the
 * agent said it started) → COMPLETED | FAILED, or EXPIRED at any open step,
 * with `error` saying which step stalled and what that usually means.
 */
@Injectable()
export class DiagnosticsCatalogService {
  private readonly logger = new Logger(DiagnosticsCatalogService.name);
  /** SNAPSHOT_SWEEP=off: this process asks for nothing automatically (Refresh still works). */
  private readonly autoEnabled = sweepEnabled(process.env);
  private readonly pacer = new Pacer(perMinuteFrom(process.env));
  private scheduleCache: { at: number; value: SnapshotSchedule } | null = null;
  /**
   * `${endpointId}:${key}` → when someone last read that snapshot. A read
   * within WATCH_WINDOW_MS means the tab is open, and the key gets the
   * watched cadence. In memory, because the API runs as one process
   * (docs/server-sizing.md); a restart only forgets who was looking.
   */
  private readonly watched = new Map<string, number>();
  /**
   * endpointId → until when its heartbeats need not re-check the schedule
   * (0.36, snapshot-schedule.ts quietUntil): it was checked, nothing was due,
   * and nothing is due before then. Dropped by a result, an expiry or a
   * schedule change; bounded; a restart only means one full check each.
   */
  private readonly quiet = new Map<string, number>();
  /** SNAPSHOT_QUIET=off: check the schedule on every heartbeat (a suite that moves run times in the database). */
  private readonly quietEnabled = process.env.SNAPSHOT_QUIET !== 'off';
  /** SECURITY_SWEEP=off (0.120): this process asks for no security check on its own (Run still works). */
  private readonly securityEnabled = securitySweepEnabled(process.env);
  private readonly securityPacer = new Pacer(SECURITY_PER_MINUTE);
  /** endpointId → until when its heartbeats need not look at the security schedule (as `quiet`, for security keys). */
  private readonly securityQuiet = new Map<string, number>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly abuse: AbuseGuardService,
    private readonly policy: AccessPolicyService,
    private readonly inventory: EndpointInventoryService,
    private readonly monitoring: MonitoringService,
    private readonly findings: SecurityFindingsService,
    // 0.282 (§289): security_baseline's identity section, recorded and matched; never fails the report.
    @Optional() @Inject(MdmCorrelationService) private readonly mdmCorrelation?: MdmCorrelationService,
  ) {}

  private can(actor: ActorContext, cap: Capability) {
    return actor.isPlatformAdmin || actor.capabilities.includes(cap);
  }

  /**
   * 0.183 (§173, L1): may this caller read a result gated by `cap` on this
   * computer? For a technician the capability and the computer come from one
   * grant (technicianGrantAllows), never one grant's capability and another's
   * computer.
   */
  private canOn(actor: ActorContext, cap: Capability, endpointId: string) {
    if (actor.technician) return technicianGrantAllows(actor.technician, cap, endpointId);
    return this.can(actor, cap);
  }

  /**
   * Business scope, then the device-list visibility rule (0.33): a Business
   * User sees only the computers granted to them or COMPANY_WIDE ones, so a
   * computer they cannot see in the list is a missing one here too — for
   * requesting, for the history and for snapshots. Before 0.33 only business
   * scope was checked, and a run requested that way failed at delivery.
   */
  private async assertVisible(actor: ActorContext, endpointId: string, cap: Capability) {
    const endpoint = await this.acl.assertEndpointInScope(actor, endpointId, cap);
    const visible = await this.prisma.endpoint.count({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] } });
    if (!visible) throw new NotFoundException('Computer not found');
    return endpoint;
  }

  // ── Console side ──────────────────────────────────────────────────────────

  /** The catalog for one computer, with what this person may run on it. */
  async catalogFor(actor: ActorContext, endpointId: string) {
    await this.assertVisible(actor, endpointId, 'computers:view');
    this.acl.assertCapability(actor, 'computers:view');
    const [ep, node, inv] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, isOnline: true, lastSeenAt: true, agentVersion: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { osCaption: true, osBuild: true, collectedAt: true } }),
    ]);
    const supported = isWindows(ep?.platform);
    return {
      supported,
      agentBound: !!node?.agentSecretHash,
      isOnline: !!ep?.isOnline,
      lastSeenAt: ep?.lastSeenAt ?? null,
      agentVersion: ep?.agentVersion ?? null,
      // 0.76: from the stored inventory and a static table; nothing is asked of the computer.
      osSupport: supported ? osSupport(inv?.osCaption, inv?.osBuild, inv?.collectedAt?.toISOString() ?? null, Date.now()) : null,
      items: publicCatalog().map((e) => ({
        ...e,
        allowed: this.canOn(actor, e.capability as Capability, endpointId),
        // 0.76: known to be older than the release that added this key (unknown versions are not refused).
        needsNewerAgent: agentTooOld(e, ep?.agentVersion),
      })),
    };
  }

  /**
   * Ask a computer to run one catalog diagnostic. The body is a key and
   * nothing else; an unknown key is refused before anything is written.
   */
  async request(actor: ActorContext, endpointId: string, key: unknown, rawParams?: unknown) {
    if (!isCatalogKey(key)) {
      throw new BadRequestException({ code: 'UNKNOWN_DIAGNOSTIC', message: `Not a catalog diagnostic. Known: ${CATALOG.map((e) => e.key).join(', ')}` });
    }
    const entry = catalogEntry(key)!;
    // 0.76: the closed parameter schema, before anything is read or written.
    // A key without one takes nothing; dns_lookup and tcp_port take exactly theirs.
    const parsed = parseDiagnosticParams(key, rawParams);
    if (!parsed.ok) throw new BadRequestException({ code: 'INVALID_DIAGNOSTIC_PARAMS', message: parsed.error });
    const params = parsed.params;
    const cap = entry.capability as Capability;
    const endpoint = await this.assertVisible(actor, endpointId, cap);
    this.acl.assertCapability(actor, cap);
    if (endpoint.status === 'ARCHIVED') throw new BadRequestException({ code: 'ENDPOINT_ARCHIVED', message: 'This device is archived.' });
    // 0.57 (§70): nothing runs on a computer in the unassigned pool.
    assertAssigned(endpoint);

    const [ep, node] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, agentVersion: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
    ]);
    if (!isWindows(ep?.platform)) {
      throw new BadRequestException({ code: 'DIAGNOSTIC_OS_UNSUPPORTED', message: `${entry.label} runs on Windows devices with the standard agent.` });
    }
    // The heartbeat only hands work to a machine that proved it is the device;
    // staging for one that never has would look like it worked and do nothing.
    if (!node?.agentSecretHash) {
      throw new ConflictException({ code: 'AGENT_NOT_BOUND', message: 'This device has never authenticated with a device secret, so it cannot be asked to run anything. Re-run the installer on it once.' });
    }
    // 0.76: an agent known to predate this key would only refuse it.
    if (agentTooOld(entry, ep?.agentVersion)) {
      throw new ConflictException({ code: 'DIAGNOSTIC_NEEDS_NEWER_AGENT', message: `${entry.label} needs agent ${entry.minAgent} or later; this device reports ${ep?.agentVersion}. Update the agent from the Agent card (a signed agent gets it with the next signed release).` });
    }

    // One open run of a key per computer: a second click returns the first —
    // for a key with parameters, only one asked with the same parameters.
    const existing = await this.prisma.diagnosticRun.findFirst({ where: { endpointId, key, status: { in: [...OPEN] } }, orderBy: { requestedAt: 'desc' } });
    if (existing && existing.expiresAt > new Date() && JSON.stringify(existing.params ?? null) === JSON.stringify(params)) return { run: await this.present(actor, existing), deduplicated: true };

    const since = new Date(Date.now() - minutes(RATE_WINDOW_MINUTES));
    const [perDevice, perUser] = await Promise.all([
      // People's requests only: automatic snapshots (0.35) must not use up a technician's Refresh.
      // 0.270 (§273): a network monitor's agent checks (networkMonitorId) are paced by the monitor, not counted against a person's own runs.
      this.prisma.diagnosticRun.count({ where: { endpointId, requestedById: { not: null }, networkMonitorId: null, requestedAt: { gte: since } } }),
      this.prisma.diagnosticRun.count({ where: { requestedById: actor.userId, networkMonitorId: null, requestedAt: { gte: since } } }),
    ]);
    if (perDevice >= MAX_RUNS_PER_DEVICE || perUser >= MAX_RUNS_PER_USER) {
      throw new HttpException({
        code: 'DIAGNOSTIC_RATE_LIMITED',
        message: perDevice >= MAX_RUNS_PER_DEVICE
          ? `This computer has had ${perDevice} diagnostics in the last ${RATE_WINDOW_MINUTES} minutes; wait a few minutes.`
          : `You have run ${perUser} diagnostics in the last ${RATE_WINDOW_MINUTES} minutes; wait a few minutes.`,
      }, HttpStatus.TOO_MANY_REQUESTS);
    }

    // The fleet abuse guard and identity pauses, as for an event-log fetch:
    // read-only evidence, counted against devices and businesses, not writes.
    const admit = await this.abuse.admit({
      identity: `user:${actor.userId}`, tier: this.policy.tierFor(actor, endpointId), kind: 'EVIDENCE',
      endpointId, customerId: endpoint.customerId, entryPoint: 'ui',
    });
    if (!admit.ok) throw new ForbiddenException({ code: admit.reason.toUpperCase(), message: admit.message });

    const run = await this.prisma.diagnosticRun.create({
      data: {
        endpointId, tenantId: endpoint.tenantId, customerId: endpoint.customerId, key,
        ...(params ? { params: params as Prisma.InputJsonValue } : {}),
        requestedById: actor.userId, expiresAt: new Date(Date.now() + minutes(PICKUP_TTL_MINUTES)),
      },
    });
    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'ENDPOINT_DIAGNOSTIC_REQUESTED', resource: 'endpoint', resourceId: endpointId,
      // The canonical parameters (a host name, a port, a timeout): what the computer was asked to reach.
      meta: { runId: run.id, key, capability: cap, risk: entry.risk, ...(params ? { params } : {}) },
    });
    return { run: await this.present(actor, run), deduplicated: false };
  }

  /**
   * Recent runs, newest first. Results only where the reader holds the key's
   * capability. A snapshot key's result (up to 128 KB) is left out here —
   * `resultOnTab` says where it is — so the history stays small.
   */
  async history(actor: ActorContext, endpointId: string, limit = 20) {
    await this.assertVisible(actor, endpointId, 'computers:view');
    this.acl.assertCapability(actor, 'computers:view');
    await this.expire({ endpointId });
    // 0.270 (§273): a network monitor's recurring agent checks are shown on its monitor, not in the computer's run history.
    const rows = await this.prisma.diagnosticRun.findMany({ where: { endpointId, networkMonitorId: null }, orderBy: { requestedAt: 'desc' }, take: Math.min(Math.max(limit, 1), 50) });
    return (await this.presentMany(actor, rows)).map((r) => (isSnapshotKey(r.key) ? { ...r, result: null, resultOnTab: true } : r));
  }

  /**
   * The workspace snapshot for one snapshot key (0.33): the newest completed
   * result, and whatever happened since — a run still open (the Refresh in
   * flight) or the newest one that failed or expired after it. Reading a
   * snapshot reads what is stored; only a POST to runs asks the computer.
   */
  async snapshot(actor: ActorContext, endpointId: string, key: unknown) {
    if (!isSnapshotKey(key)) {
      throw new BadRequestException({ code: 'UNKNOWN_SNAPSHOT', message: 'Not a snapshot. Known: process_list, service_list, network_adapters' });
    }
    const entry = catalogEntry(key)!;
    const cap = entry.capability as Capability;
    await this.assertVisible(actor, endpointId, cap);
    this.acl.assertCapability(actor, cap);
    await this.expire({ endpointId });
    // Reading the tab is what "watched" means (0.35): only after the
    // visibility and capability checks above, so nobody can make a computer
    // they cannot see collect anything.
    this.markWatched(endpointId, key);
    const [ep, node, latest, newest, schedule, history] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, isOnline: true, lastSeenAt: true, status: true, agentVersion: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
      this.prisma.diagnosticRun.findFirst({ where: { endpointId, key, status: 'COMPLETED' }, orderBy: { completedAt: 'desc' } }),
      this.prisma.diagnosticRun.findFirst({ where: { endpointId, key }, orderBy: { requestedAt: 'desc' } }),
      this.schedule(),
      this.keyHistory(endpointId),
    ]);
    const now = Date.now();
    const computer = { status: ep?.status, platform: ep?.platform, agentBound: !!node?.agentSecretHash, agentVersion: ep?.agentVersion, lastSeenAt: ep?.lastSeenAt };
    const automatic = automaticState({ schedule, processEnabled: this.autoEnabled, key, computer, history: history[key], watched: this.isWatched(endpointId, key, now), now });
    const since = newest && (!latest || newest.id !== latest.id) && newest.requestedAt > (latest?.requestedAt ?? new Date(0)) ? newest : null;
    const [shownLatest, shownSince] = await Promise.all([
      latest ? this.present(actor, latest) : null,
      since ? this.present(actor, since) : null,
    ]);
    return {
      key, label: entry.label, tab: entry.tab,
      supported: isWindows(ep?.platform), agentBound: !!node?.agentSecretHash,
      isOnline: !!ep?.isOnline, lastSeenAt: ep?.lastSeenAt ?? null,
      agentVersion: ep?.agentVersion ?? null,
      // 0.35: whether the agent itself is checking in. isOnline can be true
      // through RustDesk alone (0.34), and then nothing will be collected.
      agentSilent: ineligible(computer, now) === 'agent_silent',
      automatic,
      // takenAt is when the computer reported it, which is when it was read.
      takenAt: latest?.completedAt ?? null,
      latest: shownLatest,
      pending: shownSince && OPEN.includes(shownSince.status as (typeof OPEN)[number]) ? shownSince : null,
      lastFailure: shownSince && !OPEN.includes(shownSince.status as (typeof OPEN)[number]) ? shownSince : null,
    };
  }

  async getRun(actor: ActorContext, endpointId: string, runId: string) {
    await this.assertVisible(actor, endpointId, 'computers:view');
    this.acl.assertCapability(actor, 'computers:view');
    await this.expire({ endpointId });
    const run = await this.prisma.diagnosticRun.findFirst({ where: { id: runId, endpointId } });
    if (!run) throw new NotFoundException('Diagnostic run not found');
    return this.present(actor, run);
  }

  private async presentMany(actor: ActorContext, rows: DiagnosticRun[]) {
    const ids = [...new Set(rows.map((r) => r.requestedById).filter((x): x is string => !!x))];
    const users = ids.length ? await this.prisma.user.findMany({ where: { id: { in: ids } }, select: { id: true, firstName: true, lastName: true, email: true } }) : [];
    const byId = new Map(users.map((u) => [u.id, u]));
    return rows.map((r) => this.shape(actor, r, r.requestedById ? byId.get(r.requestedById) : undefined));
  }
  private async present(actor: ActorContext, row: DiagnosticRun) {
    return (await this.presentMany(actor, [row]))[0];
  }
  private shape(actor: ActorContext, r: DiagnosticRun, u?: { firstName: string | null; lastName: string | null; email: string }) {
    // A run with no requester is an automatic snapshot (0.35): the server asked.
    const entry = catalogEntry(r.key);
    const readable = !!entry && this.canOn(actor, entry.capability as Capability, r.endpointId);
    return {
      id: r.id, key: r.key, label: entry?.label ?? r.key, status: r.status,
      requestedAt: r.requestedAt, deliveredAt: r.deliveredAt, startedAt: r.startedAt, completedAt: r.completedAt, expiresAt: r.expiresAt,
      automatic: r.requestedById === null,
      requestedBy: { id: r.requestedById, name: u ? ([u.firstName, u.lastName].filter(Boolean).join(' ') || u.email) : null },
      error: r.error, truncated: r.truncated, resultBytes: r.resultBytes,
      // 0.76: the canonical parameters a palette run was asked with (dns_lookup, tcp_port).
      params: r.params ?? null,
      // A recent_system_errors result is event-log text: someone who can see
      // the computer but not read its logs sees that it ran, not what it said.
      result: readable ? r.result : null,
      resultWithheld: !readable && r.result !== null,
      // 0.76: what it means, item by item, judged at the time it was read.
      // 0.120: security_baseline is read through its controls (security-center/controls.ts).
      interpretation: readable && r.status === 'COMPLETED' && r.result
        ? (r.key === 'security_baseline' ? baselineInterpretation(r.result, r.completedAt?.toISOString() ?? null) : interpret(r.key, r.result, r.completedAt?.toISOString() ?? null))
        : null,
    };
  }

  // ── Expiry ────────────────────────────────────────────────────────────────

  /**
   * Close out runs that stalled, saying where. Audited one by one, so an
   * expiry is as visible afterwards as a completion.
   */
  async expire(where: { endpointId?: string } = {}) {
    const now = Date.now();
    const open = await this.prisma.diagnosticRun.findMany({ where: { ...where, status: { in: [...OPEN] } } });
    for (const r of open) {
      const entry = catalogEntry(r.key);
      let why: string | null = null;
      if (r.status === 'REQUESTED' && r.expiresAt.getTime() < now) {
        why = `Not picked up: the computer did not check in within ${PICKUP_TTL_MINUTES} minutes of the request. It is probably offline, asleep, or its heartbeat task is not running.`;
      } else if (r.status === 'DELIVERED' && r.deliveredAt && now - r.deliveredAt.getTime() > minutes(START_TTL_MINUTES)) {
        why = `Delivered to the computer but never started. Its agent probably predates the diagnostics catalog (0.31) — reinstall the agent from the Specs tab.`;
      } else if (r.status === 'RUNNING' && r.startedAt && entry && now - r.startedAt.getTime() > minutes(RUN_TTL_MINUTES[entry.duration])) {
        why = `Started, but no result arrived within ${RUN_TTL_MINUTES[entry.duration]} minutes. The computer may have gone offline mid-run.`;
      }
      if (!why) continue;
      const n = await this.prisma.diagnosticRun.updateMany({ where: { id: r.id, status: r.status }, data: { status: 'EXPIRED', error: why, completedAt: new Date() } });
      if (n.count) { this.quiet.delete(r.endpointId); this.securityQuiet.delete(r.endpointId); await this.auditDone(r, 'expired', { reason: why.split(':')[0] }); }
    }
  }

  private async auditDone(r: DiagnosticRun, outcome: 'completed' | 'failed' | 'expired', extra: Record<string, unknown> = {}) {
    // An automatic snapshot (0.35) is not audited run by run: at 5,000
    // computers that would be tens of thousands of audit entries a day for
    // housekeeping nobody asked for, in a log that can never be pruned. Its
    // record is the run itself (requestedById null, shown as "Automatic"),
    // and the schedule that caused it is audited when it changes.
    if (r.requestedById === null) return;
    // 0.270 (§273): nor is a network monitor's agent check, run by run (every
    // five minutes or more, per monitor). Its record is the run, linked to the
    // monitor; the monitor's creation and every change to it are audited.
    if (r.networkMonitorId) return;
    await this.audit.log({
      tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined,
      action: 'ENDPOINT_DIAGNOSTIC_COMPLETED', resource: 'endpoint', resourceId: r.endpointId,
      meta: { runId: r.id, key: r.key, outcome, requestedById: r.requestedById, ...extra },
    });
  }

  // ── Automatic snapshots (0.35) ────────────────────────────────────────────

  /** The platform-wide schedule, cached for 30 s (it is read on every heartbeat). */
  async schedule(fresh = false): Promise<SnapshotSchedule> {
    if (!fresh && this.scheduleCache && Date.now() - this.scheduleCache.at < SCHEDULE_CACHE_MS) return this.scheduleCache.value;
    const row = await this.prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: SCHEDULE_SELECT });
    const value = scheduleFrom(row);
    this.scheduleCache = { at: Date.now(), value };
    return value;
  }

  private markWatched(endpointId: string, key: SnapshotKey) {
    const now = Date.now();
    this.watched.set(`${endpointId}:${key}`, now);
    // Bounded: forget anyone who stopped looking, once the map grows.
    if (this.watched.size > 5_000) for (const [k, at] of this.watched) if (now - at > WATCH_WINDOW_MS) this.watched.delete(k);
  }
  private isWatched(endpointId: string, key: SnapshotKey, now = Date.now()) {
    const at = this.watched.get(`${endpointId}:${key}`);
    return at !== undefined && now - at <= WATCH_WINDOW_MS;
  }

  /** Per snapshot key on one computer: the newest completion, the newest automatic attempt, and whether one is open. One query. */
  private async keyHistory(endpointId: string): Promise<Record<SnapshotKey, KeyHistory>> {
    const rows = await this.prisma.$queryRaw<{ key: string; last_ok: Date | null; last_auto: Date | null; last_auto_status: string | null; open: boolean }[]>`
      SELECT r."key",
        max(r."completedAt") FILTER (WHERE r."status" = 'COMPLETED') AS last_ok,
        max(r."requestedAt") FILTER (WHERE r."requestedById" IS NULL) AS last_auto,
        (array_agg(r."status"::text ORDER BY r."requestedAt" DESC) FILTER (WHERE r."requestedById" IS NULL))[1] AS last_auto_status,
        bool_or(r."status" IN ('REQUESTED', 'DELIVERED', 'RUNNING')) AS open
      FROM "DiagnosticRun" r
      WHERE r."endpointId" = ${endpointId} AND r."key" IN ('process_list', 'service_list', 'network_adapters')
      GROUP BY r."key"`;
    const out = {} as Record<SnapshotKey, KeyHistory>;
    for (const k of SNAPSHOT_KEYS) {
      const r = rows.find((x) => x.key === k);
      out[k] = {
        lastCompletedAt: r?.last_ok ?? null, lastAutoRequestedAt: r?.last_auto ?? null,
        lastAutoFailed: r?.last_auto_status === 'FAILED' || r?.last_auto_status === 'EXPIRED', open: !!r?.open,
      };
    }
    return out;
  }

  /**
   * Stage the snapshot keys this computer is due for, on the heartbeat that
   * found them stale. Called only from forHeartbeat, which only an
   * authenticated heartbeat reaches. Writes no audit entry (see auditDone).
   */
  private async scheduleAutomatic(endpointId: string) {
    if (!this.autoEnabled) return;
    const schedule = await this.schedule();
    if (!schedule.enabled) return;
    // Nothing can be due yet (and no tab is open on it): no queries at all.
    const q = this.quiet.get(endpointId);
    if (q !== undefined) {
      const t = Date.now();
      if (q > t && !SNAPSHOT_KEYS.some((k) => this.isWatched(endpointId, k, t))) return;
      this.quiet.delete(endpointId);
    }
    const [ep, node] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { status: true, platform: true, agentVersion: true, lastSeenAt: true, tenantId: true, customerId: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
    ]);
    const now = Date.now();
    if (!ep || ineligible({ ...ep, agentBound: !!node?.agentSecretHash }, now)) return;
    const history = await this.keyHistory(endpointId);
    const due = dueKeys(schedule, now, history, (k) => this.isWatched(endpointId, k, now));
    if (!due.length) {
      const until = quietUntil(schedule, history, now, QUIET_CAP_MS);
      if (until !== null && this.quietEnabled) {
        if (this.quiet.size >= QUIET_MAX_ENTRIES) this.quiet.clear();
        this.quiet.set(endpointId, until);
      }
    }
    for (const d of due) {
      // Someone is looking: not held back. Otherwise the fleet-wide pacer decides.
      if (d.basis !== 'watch' && !this.pacer.take(now)) continue;
      await this.pruneAutomatic(endpointId, d.key, null);
      try {
        await this.prisma.diagnosticRun.create({
          data: {
            endpointId, tenantId: ep.tenantId, customerId: ep.customerId, key: d.key,
            requestedById: null, expiresAt: new Date(now + minutes(PICKUP_TTL_MINUTES)),
          },
        });
      } catch (e) {
        // The partial unique index: another heartbeat staged it first.
        if ((e as { code?: string })?.code !== 'P2002') throw e;
      }
    }
  }

  /** Per security key on one computer, as keyHistory does for snapshots. One query. */
  private async securityHistory(endpointId: string, underAppControl: boolean): Promise<Partial<Record<ScheduledKey, SecurityKeyHistory>>> {
    const rows = await this.prisma.$queryRaw<{ key: string; last_ok: Date | null; last_auto: Date | null; last_auto_status: string | null; open: boolean }[]>`
      SELECT r."key",
        max(r."completedAt") FILTER (WHERE r."status" = 'COMPLETED') AS last_ok,
        max(r."requestedAt") FILTER (WHERE r."requestedById" IS NULL) AS last_auto,
        (array_agg(r."status"::text ORDER BY r."requestedAt" DESC) FILTER (WHERE r."requestedById" IS NULL))[1] AS last_auto_status,
        bool_or(r."status" IN ('REQUESTED', 'DELIVERED', 'RUNNING')) AS open
      FROM "DiagnosticRun" r
      WHERE r."endpointId" = ${endpointId} AND r."key" IN ('defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline', 'app_control_audit')
      GROUP BY r."key"`;
    const out: Partial<Record<ScheduledKey, SecurityKeyHistory>> = {};
    for (const k of underAppControl ? SCHEDULED_KEYS : SECURITY_SCAN_KEYS) {
      const r = rows.find((x) => x.key === k);
      out[k] = {
        lastCompletedAt: r?.last_ok ?? null, lastAutoRequestedAt: r?.last_auto ?? null,
        lastAutoFailed: r?.last_auto_status === 'FAILED' || r?.last_auto_status === 'EXPIRED', open: !!r?.open,
      };
    }
    return out;
  }

  /**
   * 0.120 (owner decision D1, §50 widened, §114): stage the security checks
   * this computer is due for, once a day at its own slot
   * (security-schedule.ts). Called only from forHeartbeat, which only an
   * authenticated heartbeat from an agent that may act and is not pooled
   * reaches. Writes no audit entry (see auditDone); the findings these runs
   * produce are not audited one by one either.
   */
  /**
   * 0.303 (sec.application-control-scheduled-audit): under an
   * application-control policy, which is one a windows.applocker.apply or
   * .enforce plan succeeded on (app-control.service.ts deviceFacts reads the
   * same runs).
   */
  private async underAppControl(endpointId: string): Promise<boolean> {
    return (await this.prisma.actionTarget.count({ where: { endpointId, status: 'SUCCEEDED', job: { actionId: { in: ['windows.applocker.apply', 'windows.applocker.enforce'] } } } })) > 0;
  }

  private async scheduleSecurity(endpointId: string) {
    if (!this.securityEnabled) return;
    const q = this.securityQuiet.get(endpointId);
    if (q !== undefined) {
      if (q > Date.now()) return;
      this.securityQuiet.delete(endpointId);
    }
    const [ep, node] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { status: true, platform: true, agentVersion: true, lastSeenAt: true, tenantId: true, customerId: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
    ]);
    const now = Date.now();
    if (!ep || ineligible({ ...ep, agentBound: !!node?.agentSecretHash }, now)) return;
    // Never for a computer in the unassigned pool (§70); the heartbeat returns before here for one, and this says so again.
    if (!ep.tenantId || !ep.customerId) return;
    // 0.303: app_control_audit too, only on a computer under an application-control policy.
    const underAppControl = await this.underAppControl(endpointId);
    const history = await this.securityHistory(endpointId, underAppControl);
    const due = dueSecurityKeys(endpointId, now, history, (k) => agentTooOld(catalogEntry(k)!, ep.agentVersion), underAppControl);
    if (!due.length) {
      const until = securityQuietUntil(endpointId, history, now, SECURITY_QUIET_CAP_MS);
      if (until !== null && this.quietEnabled) {
        if (this.securityQuiet.size >= QUIET_MAX_ENTRIES) this.securityQuiet.clear();
        this.securityQuiet.set(endpointId, until);
      }
    }
    for (const key of due) {
      if (!this.securityPacer.take(now)) break;
      await this.pruneAutomatic(endpointId, key, null);
      try {
        await this.prisma.diagnosticRun.create({
          data: {
            endpointId, tenantId: ep.tenantId, customerId: ep.customerId, key,
            requestedById: null, expiresAt: new Date(now + minutes(PICKUP_TTL_MINUTES)),
          },
        });
      } catch (e) {
        // The partial unique index: another heartbeat staged it first.
        if ((e as { code?: string })?.code !== 'P2002') throw e;
      }
    }
  }

  /**
   * 0.149 (sec.api-reassess, §141): what asking this computer to re-run its
   * security checks now would stage, read only. The caller (the public API's
   * SecurityRequestsService) has already put the computer inside the Center's
   * scope, refused the pool and checked the `integration` pause. A refusal
   * is a code; otherwise the security keys not already open (by anyone) and
   * known to the agent, the ones open, and the ones the agent is too old for.
   */
  async reassessPlan(endpointId: string): Promise<{ refusal: 'not_windows' | 'agent_not_bound' | 'agent_too_old' | null; due: SecurityScanKey[]; pending: SecurityScanKey[]; tooOld: SecurityScanKey[] }> {
    const [ep, node, open] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, agentVersion: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
      this.prisma.diagnosticRun.findMany({ where: { endpointId, key: { in: [...SECURITY_SCAN_KEYS] }, status: { in: [...OPEN] }, expiresAt: { gt: new Date() } }, select: { key: true } }),
    ]);
    const none = { due: [], pending: [], tooOld: [] };
    if (!isWindows(ep?.platform)) return { refusal: 'not_windows', ...none };
    if (!node?.agentSecretHash) return { refusal: 'agent_not_bound', ...none };
    const tooOld = SECURITY_SCAN_KEYS.filter((k) => agentTooOld(catalogEntry(k)!, ep?.agentVersion));
    if (tooOld.length === SECURITY_SCAN_KEYS.length) return { refusal: 'agent_too_old', ...none, tooOld: [...tooOld] };
    const openKeys = new Set(open.map((r) => r.key));
    const pending = SECURITY_SCAN_KEYS.filter((k) => !tooOld.includes(k) && openKeys.has(k));
    const due = SECURITY_SCAN_KEYS.filter((k) => !tooOld.includes(k) && !openKeys.has(k));
    return { refusal: null, due, pending, tooOld: [...tooOld] };
  }

  /**
   * 0.149 (sec.api-reassess, §141): stage the security checks a PSA asked
   * for, as the ordinary requester-less runs the daily schedule makes
   * (0113's CHECK allows exactly these keys without a requester; the
   * heartbeat hands them out through isAutomaticKey). Only security keys,
   * only for an assigned computer; the caller wrote the audit row first.
   * Returns the keys staged; one another path staged first is not.
   */
  async queueReassess(endpointId: string, keys: readonly SecurityScanKey[]): Promise<SecurityScanKey[]> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { tenantId: true, customerId: true } });
    if (!ep?.tenantId || !ep.customerId) return [];
    const now = Date.now();
    const staged: SecurityScanKey[] = [];
    for (const key of SECURITY_SCAN_KEYS.filter((k) => keys.includes(k))) {
      await this.pruneAutomatic(endpointId, key, null);
      try {
        await this.prisma.diagnosticRun.create({
          data: {
            endpointId, tenantId: ep.tenantId, customerId: ep.customerId, key,
            requestedById: null, expiresAt: new Date(now + minutes(PICKUP_TTL_MINUTES)),
          },
        });
        staged.push(key);
      } catch (e) {
        // The partial unique index: the heartbeat's schedule staged it first.
        if ((e as { code?: string })?.code !== 'P2002') throw e;
      }
    }
    // The computer's next heartbeat looks at its security schedule again.
    this.securityQuiet.delete(endpointId);
    return staged;
  }

  /**
   * Automatic runs are housekeeping: only the newest completed one of a key
   * is worth keeping (older ones would pile up at 5,000 computers × 4 a day
   * of up to 128 KB). Removes this computer's finished automatic runs of
   * `key` other than the newest completed one (or `keep`). People's runs are
   * never touched here; they age out under the retention sweep (0.34), which
   * covers automatic runs too.
   */
  private async pruneAutomatic(endpointId: string, key: SnapshotKey | ScheduledKey, keep: string | null) {
    const newest = keep ?? (await this.prisma.diagnosticRun.findFirst({
      where: { endpointId, key, requestedById: null, status: 'COMPLETED' }, orderBy: { completedAt: 'desc' }, select: { id: true },
    }))?.id;
    // 0.303: an application-control read that a recorded review names is that review's evidence, and is kept.
    const reviewed = key === 'app_control_audit'
      ? (await this.prisma.appControlReview.findMany({ where: { endpointId }, select: { eventsRunId: true } })).map((r) => r.eventsRunId) : [];
    const kept = [...(newest ? [newest] : []), ...reviewed];
    await this.prisma.diagnosticRun.deleteMany({
      where: { endpointId, key, requestedById: null, status: { in: [...DONE] }, ...(kept.length ? { id: { notIn: kept } } : {}) },
    });
  }

  /** Settings → Monitoring & API → Automatic snapshots. Platform Admin only (the schedule is platform-wide). */
  async getSchedule(actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { ...(await this.schedule(true)), processEnabled: this.autoEnabled, perMinute: perMinuteFrom(process.env) };
  }

  async updateSchedule(actor: ActorContext, body: unknown) {
    this.acl.assertPlatformAdmin(actor);
    const parsed = parseScheduleUpdate(body);
    if (!parsed.ok) throw new BadRequestException({ code: 'INVALID_SNAPSHOT_SCHEDULE', message: parsed.error });
    const before = await this.schedule(true);
    await this.prisma.platformSettings.upsert({ where: { id: 'singleton' }, create: { id: 'singleton', ...parsed.data }, update: parsed.data });
    this.scheduleCache = null;
    this.quiet.clear();
    const after = await this.schedule(true);
    if (JSON.stringify(before) !== JSON.stringify(after)) {
      await this.audit.log({
        actorId: actor.userId, actorIp: actor.ip,
        action: 'SNAPSHOT_SCHEDULE_CHANGED', resource: 'platform_settings', resourceId: 'singleton',
        meta: { before, after },
      });
    }
    return { ...after, processEnabled: this.autoEnabled, perMinute: perMinuteFrom(process.env) };
  }

  // ── Agent side ────────────────────────────────────────────────────────────

  /**
   * Runs due for this computer, decided at heartbeat time. Called only for a
   * heartbeat that authenticated with the device secret. Returns ids and
   * keys — never parameters — and re-authorizes each requester first.
   */
  async forHeartbeat(endpointId: string): Promise<{ id: string; key: string; params?: unknown }[]> {
    await this.expire({ endpointId });
    try {
      await this.scheduleAutomatic(endpointId);
    } catch (e) {
      // Never cost the computer the runs a person asked for.
      this.logger.warn(`Automatic snapshots for ${endpointId}: ${String(e)}`);
    }
    try {
      await this.scheduleSecurity(endpointId);
    } catch (e) {
      this.logger.warn(`Scheduled security checks for ${endpointId}: ${String(e)}`);
    }
    const due = await this.prisma.diagnosticRun.findMany({
      where: { endpointId, status: 'REQUESTED' },
      // A person's request before an automatic snapshot (requestedById null
      // last — Postgres sorts NULLs first on DESC, hence `nulls`), oldest
      // first within each, so neither starves.
      orderBy: [{ requestedById: { sort: 'desc', nulls: 'last' } }, { requestedAt: 'asc' }], take: RUNS_PER_HEARTBEAT,
    });
    if (!due.length) return [];
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, accessMode: true, tenantId: true } });
    const out: { id: string; key: string; params?: unknown }[] = [];
    for (const r of due) {
      const entry = catalogEntry(r.key);
      // An automatic run has no requester to re-check; it was decided on this
      // heartbeat, from this computer's own state, for a snapshot key or
      // (0.120) a scheduled security key only (AUTOMATIC_KEYS).
      // 0.76: stored parameters are checked again, with the same rule, before they leave.
      const reparsed = parseDiagnosticParams(r.key, r.params ?? undefined);
      const why = !entry ? 'unknown_key' : !ep ? 'endpoint_missing' : !reparsed.ok ? 'bad_params' : r.requestedById === null ? (isAutomaticKey(r.key) ? null : 'not_automatic') : await this.requesterStillAllowed(r, entry, ep);
      if (why) {
        const n = await this.prisma.diagnosticRun.updateMany({ where: { id: r.id, status: 'REQUESTED' }, data: { status: 'FAILED', error: `Not delivered: the person who requested this is no longer allowed to (${why}).`, completedAt: new Date() } });
        if (n.count) await this.auditDone(r, 'failed', { reason: why });
        continue;
      }
      const n = await this.prisma.diagnosticRun.updateMany({ where: { id: r.id, status: 'REQUESTED' }, data: { status: 'DELIVERED', deliveredAt: new Date(), dispatchCount: { increment: 1 } } });
      if (n.count) out.push(reparsed.ok && reparsed.params ? { id: r.id, key: r.key, params: reparsed.params } : { id: r.id, key: r.key });
    }
    return out;
  }

  /** A run can wait up to its pickup window; the requester may have lost access since. */
  private async requesterStillAllowed(r: DiagnosticRun, entry: CatalogEntry, ep: { id: string; customerId: string | null; accessMode: string; tenantId: string | null }): Promise<string | null> {
    if (!r.requestedById) return 'no_requester';
    if (await this.abuse.isPaused(`user:${r.requestedById}`)) return 'requester_paused';
    const tenantId = r.tenantId ?? ep.tenantId;
    if (!tenantId) return 'no_tenant';
    const actor = await this.actors.contextFor(r.requestedById, tenantId, ep.customerId);
    if (!actor) return 'requester_inactive';
    if (!actor.isPlatformAdmin && actor.businessId !== ep.customerId) return 'requester_out_of_business';
    const cap = entry.capability as Capability;
    if (!actor.technician && !this.can(actor, cap)) return 'requester_lost_capability';
    return (await this.acl.canReachEndpoint(actor, ep as never, undefined, cap)) ? null : 'requester_lost_access';
  }

  /**
   * The agent reporting on a run it was handed. Scoped by endpoint as well
   * as run id, and the key must match the run's: a machine cannot write into
   * another machine's run, or file one diagnostic's output under another.
   */
  async report(endpointId: string, dto: { runId: string; key: string; state: string; result?: unknown; error?: string }) {
    if (!isCatalogKey(dto.key)) return dto.key === 'unknown' && dto.state === 'failed' ? this.refusedByAgent(endpointId, dto.runId) : { accepted: false, reason: 'unknown_key' };
    this.quiet.delete(endpointId);
    this.securityQuiet.delete(endpointId);
    const run = await this.prisma.diagnosticRun.findFirst({ where: { id: dto.runId, endpointId } });
    if (!run) return { accepted: false, reason: 'unknown_run' };
    if (run.key !== dto.key) return { accepted: false, reason: 'key_mismatch' };
    const entry = catalogEntry(run.key)!;

    if (dto.state === 'running') {
      const n = await this.prisma.diagnosticRun.updateMany({ where: { id: run.id, status: 'DELIVERED' }, data: { status: 'RUNNING', startedAt: new Date() } });
      return n.count ? { accepted: true } : { accepted: false, reason: `not_delivered (${run.status})` };
    }
    if (dto.state !== 'completed' && dto.state !== 'failed') return { accepted: false, reason: 'unknown_state' };
    if (run.status !== 'DELIVERED' && run.status !== 'RUNNING') return { accepted: false, reason: `already_${run.status.toLowerCase()}` };

    if (dto.state === 'failed') {
      const error = (typeof dto.error === 'string' && dto.error.trim() ? dto.error : 'The agent reported a failure with no detail.').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 500); // eslint-disable-line no-control-regex
      const n = await this.prisma.diagnosticRun.updateMany({ where: { id: run.id, status: run.status }, data: { status: 'FAILED', error, completedAt: new Date(), startedAt: run.startedAt ?? new Date() } });
      if (n.count) await this.auditDone(run, 'failed');
      return { accepted: !!n.count };
    }

    let raw = dto.result;
    if (raw !== undefined && JSON.stringify(raw).length > MAX_AGENT_RESULT_CHARS) raw = undefined;
    const shaped = await this.shapeAgentResult(endpointId, run.key, raw);
    if (!shaped) {
      const n = await this.prisma.diagnosticRun.updateMany({ where: { id: run.id, status: run.status }, data: { status: 'FAILED', error: 'The result was missing, malformed or too large and was not stored.', completedAt: new Date() } });
      if (n.count) await this.auditDone(run, 'failed', { reason: 'bad_result' });
      return { accepted: !!n.count };
    }
    const capped = capResult(shaped, resultCapFor(run.key));
    const completedAt = new Date();
    const n = await this.prisma.diagnosticRun.updateMany({
      where: { id: run.id, status: run.status },
      data: {
        status: 'COMPLETED', result: capped.result as Prisma.InputJsonValue, resultBytes: capped.bytes, truncated: capped.truncated,
        error: null, completedAt, startedAt: run.startedAt ?? new Date(),
      },
    });
    if (n.count) await this.auditDone(run, 'completed', { resultBytes: capped.bytes, truncated: capped.truncated, duration: entry.duration });
    if (n.count && run.requestedById === null && isSnapshotKey(run.key)) await this.pruneAutomatic(endpointId, run.key, run.id);
    if (n.count && run.requestedById === null && isScheduledKey(run.key)) await this.pruneAutomatic(endpointId, run.key, run.id);
    // 0.120 (§114): the one place assessment starts. Every completed security
    // check, a person's or a scheduled one, is judged into stored findings.
    if (n.count) await this.findings.assess({ id: run.id, endpointId, key: run.key, result: capped.result, completedAt: completedAt, requestedById: run.requestedById });
    // 0.282 (§289): the computer's own Entra and MDM identifiers, read on the device, into its inventory, then matched locally.
    if (n.count && run.key === 'security_baseline') await this.mdmCorrelation?.recordIdentity(endpointId, shaped.identity, completedAt);
    return { accepted: !!n.count };
  }

  /**
   * An agent that does not know a key reports it failed under the key
   * 'unknown' (heartbeat.ps1 since 0.31). That is accepted for this device's
   * own open run only, and only ever marks it FAILED — so a computer whose
   * agent predates a key says so at once instead of expiring ten minutes on.
   */
  private async refusedByAgent(endpointId: string, runId: string) {
    const run = await this.prisma.diagnosticRun.findFirst({ where: { id: runId, endpointId } });
    if (!run) return { accepted: false, reason: 'unknown_run' };
    if (run.status !== 'DELIVERED' && run.status !== 'RUNNING') return { accepted: false, reason: `already_${run.status.toLowerCase()}` };
    const error = `This computer's agent does not have the ${catalogEntry(run.key)?.label ?? run.key} check, so it refused it. Update the agent (Agent card); a signed agent gets new checks with the next signed release.`;
    const n = await this.prisma.diagnosticRun.updateMany({ where: { id: run.id, status: run.status }, data: { status: 'FAILED', error, completedAt: new Date(), startedAt: run.startedAt ?? new Date() } });
    if (n.count) await this.auditDone(run, 'failed', { reason: 'agent_unknown_key' });
    return { accepted: !!n.count };
  }

  /**
   * refresh_inventory and pending_updates reuse the existing collections:
   * the agent sends what INVENTORY_REFRESH / UPDATE_SCAN send, it is stored
   * through the inventory service exactly as those are, and the run keeps a
   * summary. service_health keeps only the monitored services this server
   * asked about, as the monitor report does.
   */
  private async shapeAgentResult(endpointId: string, key: string, raw: unknown): Promise<Record<string, unknown> | null> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const r = raw as Record<string, unknown>;
    if (key === 'refresh_inventory') {
      const inv = r.inventory;
      if (!inv || typeof inv !== 'object') return null;
      await this.inventory.recordInventory(endpointId, inv);
      const i = inv as Record<string, unknown>;
      return sanitizeResult(key, {
        collected: true, osCaption: i.osCaption, osBuild: i.osBuild,
        disks: Array.isArray(i.disks) ? i.disks.length : 0, networks: Array.isArray(i.networks) ? i.networks.length : 0, software: Array.isArray(i.software) ? i.software.length : 0,
      });
    }
    if (key === 'pending_updates') {
      const upd = r.updates;
      if (!upd || typeof upd !== 'object') return null;
      await this.inventory.recordUpdateScan(endpointId, upd);
      const u = upd as Record<string, unknown>;
      return sanitizeResult(key, { pending: u.pending, rebootRequired: u.rebootRequired, count: Array.isArray(u.pending) ? u.pending.length : 0 });
    }
    const out = sanitizeResult(key, r);
    if (out && key === 'service_health') {
      let wanted: string[] = [];
      try { wanted = ((await this.monitoring.heartbeatConfig(endpointId))?.services ?? []).map((s) => String(s).toLowerCase()); } catch (e) { this.logger.warn(`monitor config for ${endpointId}: ${String(e)}`); }
      out.monitored = (out.monitored as { name: string }[]).filter((s) => wanted.includes(s.name.toLowerCase()));
    }
    return out;
  }
}
