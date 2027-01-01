import { BadRequestException, ForbiddenException, Injectable } from '@nestjs/common';
import { Prisma, type ActionTargetStatus, type ActivityAction, type SessionStatus } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { withBusinessAndSite } from '../common/related';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { STALE_AFTER_MS } from '../patching/summary';
import { PATCH_COMPLIANCE_DEFINITION } from '../patching/compliance';
import { overviewCounts } from '../reports/fleet-sql';
import { catalogEntry } from '../actions/catalog';
import { restartPendingSentence } from '../common/platform';
import { warrantyGap } from '../warranty/vendors';
import { osSupportSql } from '../patching/os-support-sql';
import { connectivityOf, HEARTBEAT_STALE_MS, type Connectivity } from '../common/connectivity';
import {
  age, DASHBOARD_VIEWS, evidenceOf, narrowParams, narrowQueue, recordedAt, rankQueue, scopedHref, UNASSIGNED,
  type DashboardView, type NextAction, type Owner, type QueueItem,
} from './queue';
import { myDeviceIds } from '../navigation/my-device-items';
import { QueueCausesService } from './queue-causes.service';
import type { Ref } from '../common/related';

/** Reachable but not reporting: the sweep's own window (0.35: one constant, common/connectivity.ts). */
export const AGENT_SILENT_MS = HEARTBEAT_STALE_MS;
/** A session row that has not moved for this long is not shown as live. */
export const SESSION_LIVE_MS = 12 * 3_600_000;
/** Failed action targets and rollout failures look back this far. */
export const RECENT_MS = 7 * 24 * 3_600_000;
/**
 * 0.129: the queue and the attention list carry up to this many entries, not
 * 12 and 10. The dashboard pages through them a window's worth at a time and
 * groups them by device, so every record it counts is one it can reach.
 */
export const QUEUE_LIMIT = 100;
/**
 * 0.165 (ux.queue-reboot-overdue): a pending restart becomes overdue when the
 * device has not booted for this long. A restart pending on a device whose
 * last boot is unknown stays merely pending: an unknown boot is never overdue.
 */
export const REBOOT_OVERDUE_DAYS = 7;

/** A serial cleanSerial accepts: warrantyGap reads only whether there is one (0.150; 0.179, fleet-sql.ts overviewCounts' warrantyGaps). */
const USABLE_SERIAL = 'R150USABLE';

const LIVE_SESSION: SessionStatus[] = ['PENDING', 'LAUNCH_REQUESTED', 'LAUNCHER_ACKNOWLEDGED', 'CLIENT_OPENED', 'SESSION_STARTED'];
const FAILED_TARGET: ActionTargetStatus[] = ['FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED'];

/** Audit actions that say something about the estate's state or the work on it. */
const RELEVANT_ACTIVITY: ActivityAction[] = [
  'ACTION_REQUESTED', 'ACTION_APPROVAL_UPDATED', 'ACTION_DISPATCHED', 'ACTION_DISPATCH_BLOCKED', 'ACTION_RESULT', 'ACTION_CANCELED', 'ACTION_RECONCILED',
  'PATCH_DEPLOYMENT_CREATED', 'PATCH_DEPLOYMENT_UPDATED', 'PATCH_RING_REQUESTED', 'PATCH_SCAN_REQUESTED',
  'CONTAINMENT_PAUSED', 'CONTAINMENT_CLEARED',
  'MONITOR_ALERT_ACKNOWLEDGED', 'MONITOR_ALERT_RESOLVED', 'MONITOR_ALERT_TICKET_LINKED', 'MONITOR_SUPPRESSION_CHANGED',
  'ENDPOINT_ENROLLED', 'ENDPOINT_CLAIMED', 'ENDPOINT_ARCHIVED', 'ENDPOINT_RESTORED', 'ENDPOINT_AGENT_REINSTALL_REQUESTED', 'ENDPOINT_HEARTBEAT_REJECTED',
  'SESSION_LAUNCHED', 'SESSION_COMPLETED', 'QUICK_CONNECT_INITIATED',
  'SUPPORT_REQUEST_SUBMITTED', 'SUPPORT_REQUEST_CLAIMED', 'SUPPORT_REQUEST_COMPLETED',
  'UPDATE_JOB_FAILED', 'UPDATE_ROLLOUT_PAUSED',
];

const ACTIVITY_LABEL: Partial<Record<ActivityAction, string>> = {
  ACTION_REQUESTED: 'requested an approved action', ACTION_APPROVAL_UPDATED: 'approval updated', ACTION_DISPATCHED: 'action sent to the device',
  ACTION_DISPATCH_BLOCKED: 'action held back (containment)', ACTION_RESULT: 'action result received', ACTION_CANCELED: 'canceled an action', ACTION_RECONCILED: 'recorded an uncertain action\'s outcome',
  PATCH_DEPLOYMENT_CREATED: 'created a patch deployment', PATCH_DEPLOYMENT_UPDATED: 'changed a patch deployment', PATCH_RING_REQUESTED: 'requested a patch ring', PATCH_SCAN_REQUESTED: 'asked for an update scan',
  CONTAINMENT_PAUSED: 'paused actions (containment)', CONTAINMENT_CLEARED: 'lifted a containment pause',
  MONITOR_ALERT_ACKNOWLEDGED: 'acknowledged an alert', MONITOR_ALERT_RESOLVED: 'resolved an alert', MONITOR_ALERT_TICKET_LINKED: 'linked a ticket to an alert', MONITOR_SUPPRESSION_CHANGED: 'changed a maintenance window',
  ENDPOINT_ENROLLED: 'device enrolled', ENDPOINT_CLAIMED: 'device claimed', ENDPOINT_ARCHIVED: 'archived a device', ENDPOINT_RESTORED: 'restored a device',
  ENDPOINT_AGENT_REINSTALL_REQUESTED: 'asked for an agent reinstall', ENDPOINT_HEARTBEAT_REJECTED: 'heartbeat rejected',
  SESSION_LAUNCHED: 'started a remote session', SESSION_COMPLETED: 'ended a remote session', QUICK_CONNECT_INITIATED: 'started a Quick Connect session',
  SUPPORT_REQUEST_SUBMITTED: 'support request submitted', SUPPORT_REQUEST_CLAIMED: 'claimed a support request', SUPPORT_REQUEST_COMPLETED: 'closed a support request',
  UPDATE_JOB_FAILED: 'client update failed', UPDATE_ROLLOUT_PAUSED: 'client rollout paused',
};

type Biz = { id: string; name: string };
const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);
const clip = (s: string | null | undefined, n = 160) => (s ? (s.length > n ? `${s.slice(0, n - 1)}…` : s) : null);
const person = (u: { firstName: string | null; lastName: string | null; email: string } | null | undefined) =>
  u ? ([u.firstName, u.lastName].filter(Boolean).join(' ') || u.email) : null;
/** A query that only runs when its section is visible; an empty list otherwise, typed like the query. */
const when = <T>(cond: unknown, q: () => Promise<T[]>): Promise<T[]> => (cond ? q() : Promise.resolve([] as T[]));
const actionTitle = (id: string, version: number) => catalogEntry(id, version)?.title ?? id;

/**
 * The technician dashboard (0.31): what is broken, who is affected, which
 * devices need attention, what is being worked on, and what to do next.
 *
 * Scoping is the whole of the security story here, and none of it is new:
 *   devices   endpointVisibilityWhere — the same rule as the device list,
 *             so a Business User sees only computers granted to them (or
 *             company-wide) and a technician only their assignment's;
 *   alerts    MonitoringAdminService.alertWhere — the alerts list's own rule,
 *             called rather than copied so the two cannot drift;
 *   actions   a plan is shown only when EVERY computer it names is visible
 *             (as ActionsService.get requires), inside the caller's business;
 *   sessions  the sessions list's rule, narrowed further for anyone who is
 *             not an owner to sessions on computers they can see, or their own;
 *   activity  audit:view, inside the caller's business — the audit page's rule.
 * A section the caller has no capability for is null, never zero: zero would
 * be a claim.
 */
@Injectable()
export class DashboardOverviewService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly monitoring: MonitoringAdminService,
    private readonly causes: QueueCausesService,
  ) {}

  private alertScope(actor: ActorContext, scope: string | null): Prisma.MonitorAlertWhereInput | null {
    try { return this.monitoring.alertWhere(actor, scope); } catch (e) {
      if (e instanceof ForbiddenException) return null;
      throw e;
    }
  }

  async overview(actor: ActorContext, businessId?: string, opts: { siteId?: string; view?: string } = {}) {
    // 403 for a business the caller may not address, before anything is read.
    const scope = this.acl.resolveScope(actor, businessId);
    // 0.167 (§158, ux.home-views): a site and a view are checked before anything is read, and only narrow.
    const siteId = opts.siteId?.trim() || null;
    if (siteId && !/^[A-Za-z0-9_-]{8,64}$/.test(siteId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'siteId is not an id' });
    const view: DashboardView = (opts.view?.trim() || 'all') as DashboardView;
    if (!(DASHBOARD_VIEWS as readonly string[]).includes(view)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: `view is one of ${DASHBOARD_VIEWS.join(', ')}` });
    const now = new Date();
    const bizWhere = scope ? { customerId: scope } : {};

    const canDevices = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    // Everything this person may see in the scope, before the site or view: the
    // site list, sessions and recent devices are read through this one.
    const baseVisible: Prisma.EndpointWhereInput | null = canDevices
      ? { AND: [this.acl.endpointVisibilityWhere(actor, scope), { status: 'ACTIVE' }] }
      : null;
    // My devices: the caller's own favourites (one bounded read of their own rows), AND-ed with visibility.
    const mineIds = view === 'mine' && baseVisible ? await myDeviceIds(this.prisma, actor, 'favorite') : null;
    const visible: Prisma.EndpointWhereInput | null = baseVisible
      ? { AND: [baseVisible, ...(siteId ? [{ siteId }] : []), ...(mineIds ? [{ id: { in: mineIds } }] : [])] }
      : null;
    const narrowed = !!siteId || view === 'mine';
    const nar = narrowParams({ siteId, view });
    // alertWhere throws Forbidden for someone without monitoring:alerts: no section.
    const alertBase = this.alertScope(actor, scope);
    const alertWhere: Prisma.MonitorAlertWhereInput | null = alertBase && narrowed
      ? { AND: [alertBase, ...(siteId ? [{ OR: [{ siteId }, { endpoint: { siteId } }] }] : []), ...(view === 'mine' ? [{ endpointId: { in: mineIds ?? [] } }] : [])] }
      : alertBase;
    const canSessions = this.acl.can(actor, CAP.SESSIONS_VIEW);
    const canAudit = this.acl.can(actor, CAP.AUDIT_VIEW);
    const owner = this.acl.isBusinessOwner(actor);

    // ── Devices, with their stored patch evidence ───────────────────────────
    // 0.150 (ux.large-fleet-aggregates, §142): counted in the database. The
    // visible estate is still chosen by `visible` (endpointVisibilityWhere AND
    // ACTIVE), through Prisma, and only its ids leave that read; the figures
    // (connectivity, patch compliance, warranty) are reports/fleet-sql.ts's,
    // the same rules as the device page, the Patches tab and the Patch
    // compliance report (connectivityOf, deviceCompliance, warrantyState),
    // written as SQL and proved equal to them. Only the computers a list or a
    // flag names are read row by row: offline, agent silent, a restart pending,
    // and below, those an alert, an action or a session of this person names.
    const ids = visible ? (await this.prisma.endpoint.findMany({ where: visible, select: { id: true } })).map((e) => e.id) : [];
    const seen = new Set(ids);
    // 0.179 (perf.dashboard-large): the alert reads do not depend on the device
    // figures, so they are started first and run beside them; they are awaited
    // where they were, and every flag is still raised in the same order.
    const active: Prisma.MonitorAlertWhereInput | null = alertWhere ? { AND: [alertWhere, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] } : null;
    const alertSelect = {
      id: true, kind: true, severity: true, state: true, title: true, firstSeenAt: true, lastSeenAt: true, occurrences: true,
      suppressed: true, acknowledgedAt: true, acknowledgedById: true, endpointId: true,
      endpoint: { select: { id: true, name: true, hostname: true } },
      site: { select: { id: true, name: true } },
      customer: { select: { id: true, name: true } },
    } as const;
    const alertReads = active
      ? Promise.all([
          this.prisma.monitorAlert.groupBy({ by: ['state', 'severity', 'suppressed'], where: active, _count: true }),
          this.prisma.monitorAlert.groupBy({ by: ['customerId', 'severity'], where: { AND: [active, { suppressed: false }] }, _count: true }),
          this.prisma.monitorAlert.groupBy({ by: ['endpointId', 'severity'], where: { AND: [active, { suppressed: false }, { endpointId: { not: null } }] }, _count: true }),
          this.prisma.monitorAlert.findMany({ where: { AND: [active, { kind: 'SITE_OUTAGE' }] }, select: { ...alertSelect, _count: { select: { children: true } } }, orderBy: { firstSeenAt: 'asc' }, take: 20 }),
          this.prisma.monitorAlert.findMany({
            where: { AND: [alertWhere!, { state: 'OPEN', suppressed: false, parentId: null }, { kind: { not: 'SITE_OUTAGE' } }] },
            select: alertSelect, orderBy: { firstSeenAt: 'asc' }, take: 100,
          }),
          this.prisma.monitorAlert.findMany({ where: { AND: [alertWhere!, { state: 'ACKNOWLEDGED' }] }, select: alertSelect, orderBy: { acknowledgedAt: 'desc' }, take: 8 }),
          this.prisma.monitorAlert.findMany({ where: { AND: [active, { kind: 'REBOOT_PENDING' }] }, select: { endpointId: true, firstSeenAt: true } }),
        ])
      : null;
    // Started before the device figures are awaited: a failure there must not leave this one unhandled; the await below still sees its own.
    void alertReads?.catch(() => undefined);
    // 0.199 (perf.dashboard-large): the work queue's causes need only the
    // patch deployments (with `seen`) and their own reads, not the figures, so
    // they start here and run beside everything below; they are awaited where
    // they always were, so the queue's items keep their order. A deployment's
    // computers are in a JSON column, so its "every computer visible" check
    // happens here against the visible set.
    const deploymentsRead = when(visible, () => this.prisma.patchDeployment.findMany({ where: { ...bizWhere, platform: 'windows', status: { in: ['ACTIVE', 'PAUSED'] } }, include: { customer: { select: { id: true, name: true } } }, orderBy: { createdAt: 'desc' }, take: 20 }));
    const visibleDeploymentsRead = deploymentsRead.then((deployments) => deployments.filter((d) => (d.rings as unknown as { endpointIds: string[] }[]).every((r) => r.endpointIds.every((id) => seen.has(id)))));
    const ctx = { actor, scope, now };
    // The 0.165 causes and every approval queue, each through its own rule and only for someone who can act.
    const causesRead = visibleDeploymentsRead.then(async (visibleDeployments) => this.causes.all(ctx, await this.causes.securityWhere(ctx), visibleDeployments));
    void causesRead.catch(() => undefined);
    // 0.179 (perf.dashboard-large): one statement classifies the computers once for every figure.
    const counts = visible ? await overviewCounts(this.prisma, ids, now) : null;
    // 0.326 (§352, pm.os-support-fleet-warning): Windows whose support has ended or
    // ends soon, among the same visible computers, by the device list's own
    // osSupport filter SQL (osSupport()'s pairs), so the count and the list it
    // links to agree. Unknown never counts.
    const osSupportRows = visible && ids.length
      ? await this.prisma.$queryRaw<{ ended: bigint | number; ending: bigint | number }[]>`
          SELECT count(*) FILTER (WHERE ${osSupportSql('ended', now.getTime())}) AS ended,
                 count(*) FILTER (WHERE ${osSupportSql('ending', now.getTime())}) AS ending
            FROM "Endpoint" e JOIN "EndpointInventory" i ON i."endpointId" = e.id
           WHERE e.id = ANY(${ids}::text[])`
      : [];
    const osSupportCounts = { ended: Number(osSupportRows[0]?.ended ?? 0), ending: Number(osSupportRows[0]?.ending ?? 0) };
    // The sites this person can see in the scope, for the site filter (named below), read beside everything after the figures.
    const sitesRead = (baseVisible
      ? this.prisma.endpoint.groupBy({ by: ['siteId', 'customerId'], where: { AND: [baseVisible, { siteId: { not: null } }] }, orderBy: [{ siteId: 'asc' }, { customerId: 'asc' }], take: 500 })
      : Promise.resolve([])).then((rows) => withBusinessAndSite(this.prisma, rows));
    void sitesRead.catch(() => undefined);
    const flagged = counts ? await withBusinessAndSite(this.prisma, counts.flagged) : [];
    const offlineByBiz = counts?.offlineByCustomer ?? new Map<string, number>();
    const label = (e: { name: string; hostname: string | null }) => e.hostname || e.name;

    type Attention = { device: { id: string; name: string }; business: Biz | null; score: number; reasons: string[]; isOnline: boolean; connectivity: Connectivity; lastSeenAt: string | null };
    const attention = new Map<string, Attention>();
    // Raised in the order the dashboard always raised them (each computer's own
    // state, then its alerts, then its actions) and named once the computers
    // they concern have been read (see "Named computers" below).
    const flags: { id: string; score: number; reason: string }[] = [];
    const flag = (id: string, score: number, reason: string) => {
      if (!seen.has(id)) return; // not a computer this person can see
      flags.push({ id, score, reason });
    };

    const patch = counts?.patch ?? { total: 0, fresh: 0, upToDate: 0, needsUpdates: 0, stale: 0, noScan: 0, newestScanAt: null as Date | null, oldestFreshScanAt: null as Date | null };
    const restart: { device: { id: string; name: string }; business: Biz | null; site?: Ref | null; source: 'scan' | 'alert'; evidenceAt: string | null; stale: boolean }[] = [];
    const online = counts?.online ?? 0, agentSilent = counts?.agentSilent ?? 0, total = counts?.total ?? 0;
    const offline: { id: string; name: string; business: Biz | null; lastSeenAt: string | null }[] = [];

    for (const e of flagged) {
      // 0.35: "online" counts only computers whose agent is checking in. One
      // that RustDesk can reach while its agent is silent is counted apart
      // (agentSilent), never inside online — isOnline alone means reachable.
      // 0.150: `conn` is connectivityOf's rule in SQL (fleet-sql.ts).
      if (e.conn === 'agent_silent') {
        flag(e.id, 1, `Agent silent for ${e.lastSeenAt ? age(e.lastSeenAt, now) : 'ever'}: reachable through RustDesk, but nothing it reports is current`);
      } else if (e.conn === 'offline') {
        offline.push({ id: e.id, name: label(e), business: e.customer, lastSeenAt: iso(e.lastSeenAt) });
        flag(e.id, 2, e.lastSeenAt ? `Offline, last seen ${age(e.lastSeenAt, now)} ago` : 'Offline, never checked in');
      }
      // The compliance rule is shared with the Patch compliance report
      // (patching/compliance.ts; in SQL, reports/fleet-sql.ts), so the two can never count differently.
      const at = e.scanAt;
      if (e.rebootRequired) {
        const stale = e.freshness !== 'fresh';
        restart.push({ device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, source: 'scan', evidenceAt: iso(at), stale });
        flag(e.id, 1, `Restart pending (update scan ${at ? `${age(at, now)} old` : 'of unknown age'}${stale ? ', stale' : ''})`);
      }
    }
    offline.sort((a, b) => (b.lastSeenAt ?? '').localeCompare(a.lastSeenAt ?? ''));
    // 0.56: hardware warranty, from the stored end dates (warranty/vendors.ts warrantyState).
    // 0.61: of the unknown ones, how many a vendor lookup that is not switched on (or failing on its
    // credential) could answer — the tile says so and links to the report, which says why per computer.
    // 0.150: counted in SQL; "why no date" is warrantyGap, judged once per group of what it reads.
    const warranty = { expired: counts?.warranty.expired ?? 0, within30: counts?.warranty.within30 ?? 0, within90: counts?.warranty.within90 ?? 0, unknown: counts?.warranty.unknown ?? 0, unknownFixable: 0 };
    const lookupsOn = warranty.unknown
      ? (await this.prisma.warrantyVendor.findMany({ where: { enabled: true, secretEnc: { not: null } }, select: { vendor: true } })).map((v) => v.vendor)
      : [];
    if (warranty.unknown) {
      for (const g of counts?.warrantyGaps ?? []) {
        const gap = warrantyGap({
          hasInventory: g.hasInventory, manufacturer: g.manufacturer, model: g.model,
          // The group says whether the serial is usable (cleanSerial's rule); warrantyGap reads only that.
          serial: g.serialUsable ? USABLE_SERIAL : null, enabled: lookupsOn, lookupResult: g.lookupResult, lookupAt: g.looked ? new Date(0) : null,
        });
        if (gap.settings) warranty.unknownFixable += g.count;
      }
    }

    // ── Alerts ──────────────────────────────────────────────────────────────
    // (started above, beside the device figures)
    const [alertGroups, alertByBiz, alertByDevice, outages, openAlerts, acknowledged, rebootAlerts] = alertReads ? await alertReads : [[], [], [], [], [], [], []];
    // 0.55: Recent alerts — open and acknowledged, newest first. Inside the
    // alerts list's own rule (monitoring:alerts) AND, for a computer's alert,
    // the device list's visibility rule: a row never names a computer this
    // person cannot open. A site outage (no computer) needs only the first.
    // With nothing to show, the panel says whether any monitor applies here.
    const [recentAlerts, monitorsConfigured] = active
      ? await Promise.all([
          this.prisma.monitorAlert.findMany({
            where: { AND: [active, { OR: [{ endpointId: null }, { endpoint: this.acl.endpointVisibilityWhere(actor, scope) }] }] },
            select: { ...alertSelect, autoTicket: { select: { status: true, ref: true, url: true } } },
            orderBy: { firstSeenAt: 'desc' }, take: 12,
          }),
          this.prisma.monitorRule.count({ where: { enabled: true, ...(scope ? { OR: [{ scopeKey: 'global' }, { customerId: scope }] } : {}) } }),
        ])
      : [[], 0];
    const sum = (f: (r: (typeof alertGroups)[number]) => boolean) => alertGroups.filter(f).reduce((n, r) => n + r._count, 0);
    const live = (r: (typeof alertGroups)[number]) => !r.suppressed;

    // Users named as acknowledgers — only for alerts already in scope.
    const ackIds = [...new Set(acknowledged.map((a) => a.acknowledgedById).filter((x): x is string => !!x))];
    const ackUsers = new Map((ackIds.length ? await this.prisma.user.findMany({ where: { id: { in: ackIds } }, select: { id: true, firstName: true, lastName: true, email: true } }) : []).map((u) => [u.id, person(u)]));

    // ── Approved actions and patch deployments ──────────────────────────────
    // A plan is visible only if every computer it names is: the same rule
    // ActionsService.get applies, and stricter for a Business User, whose
    // visibility is their ComputerAccess grants.
    const jobVisible: Prisma.ActionJobWhereInput | null = visible
      ? { AND: [bizWhere, { targets: { some: {} } }, { targets: { every: { endpoint: visible } } }] }
      : null;
    const jobSelect = {
      id: true, actionId: true, actionVersion: true, status: true, reason: true, createdAt: true, notAfter: true, approvalsRequired: true,
      dispatchedAt: true, deploymentId: true, ring: true,
      customer: { select: { id: true, name: true } },
      endpoint: { select: { id: true, name: true, hostname: true } },
      _count: { select: { targets: true } },
    } as const;
    const [awaiting, inFlight, badTargets, visibleDeployments, rollFails] = await Promise.all([
      when(jobVisible, () => this.prisma.actionJob.findMany({ where: { AND: [jobVisible!, { status: 'AWAITING_APPROVAL', notAfter: { gt: now } }] }, select: jobSelect, orderBy: { createdAt: 'asc' }, take: 20 })),
      when(jobVisible, () => this.prisma.actionJob.findMany({ where: { AND: [jobVisible!, { status: { in: ['APPROVED', 'DISPATCHED'] } }] }, select: jobSelect, orderBy: { createdAt: 'desc' }, take: 10 })),
      when(jobVisible, () => this.prisma.actionTarget.findMany({
            where: {
              job: jobVisible!, reconciledAt: null,
              OR: [{ status: 'UNKNOWN' }, { status: { in: FAILED_TARGET }, updatedAt: { gte: new Date(now.getTime() - RECENT_MS) } }],
            },
            select: {
              id: true, status: true, statusReason: true, updatedAt: true, resultAt: true, endpointId: true,
              job: { select: { id: true, actionId: true, actionVersion: true, deploymentId: true, requestedById: true, customerId: true, customer: { select: { id: true, name: true } } } },
            },
            orderBy: { updatedAt: 'asc' }, take: 50,
          })),
      // 0.165: whole rows, so the work queue can ask PatchingService.blockedRings (read-only) about them (read above, beside the figures).
      visibleDeploymentsRead,
      // Client (RustDesk / agent) rollouts are a Platform Admin's: the
      // rollouts API is admin-only, so their failures are too.
      actor.isPlatformAdmin
        ? this.prisma.updateJob.findMany({ where: { ...bizWhere, status: 'FAILED', updatedAt: { gte: new Date(now.getTime() - RECENT_MS) } }, select: { rolloutId: true, updatedAt: true, rollout: { select: { name: true, status: true } } }, take: 200 })
        : null,
    ]);

    // ── Sessions ────────────────────────────────────────────────────────────
    const seeOthers = owner || this.acl.can(actor, CAP.HISTORY_VIEW);
    const sessionWhere: Prisma.SupportSessionWhereInput | null = canSessions
      ? {
          AND: [
            bizWhere,
            seeOthers ? {} : { technicianId: actor.userId },
            // Not an owner: other people's sessions only on computers this person can see.
            // 0.167: live sessions are the customer's, never narrowed by a site or a view (the sessions page cannot be).
            owner ? {} : { OR: [{ technicianId: actor.userId }, ...(baseVisible ? [{ endpoint: baseVisible }] : [])] },
          ],
        }
      : null;
    const sessionSelect = {
      id: true, status: true, createdAt: true, lastSignalAt: true, connectionConfirmedAt: true, statusSource: true, isAdHoc: true,
      technician: { select: { id: true, firstName: true, lastName: true, email: true } },
      endpoint: { select: { id: true, name: true, hostname: true } },
      customer: { select: { id: true, name: true } },
    } as const;
    const [liveSessions, mine, activity] = await Promise.all([
      when(sessionWhere, () => this.prisma.supportSession.findMany({ where: { AND: [sessionWhere!, { status: { in: LIVE_SESSION } }, { updatedAt: { gte: new Date(now.getTime() - SESSION_LIVE_MS) } }] }, select: { ...sessionSelect, updatedAt: true }, orderBy: { createdAt: 'desc' }, take: 10 })),
      // This person's own recent sessions: the devices they were last on.
      when(visible, () => this.prisma.supportSession.findMany({ where: { ...bizWhere, technicianId: actor.userId, endpoint: visible! }, select: { createdAt: true, status: true, endpointId: true }, orderBy: { createdAt: 'desc' }, take: 40 })),
      canAudit
        ? this.prisma.activityLog.findMany({
            where: { ...bizWhere, action: { in: RELEVANT_ACTIVITY }, createdAt: { gte: new Date(now.getTime() - RECENT_MS) } },
            select: { id: true, action: true, resource: true, resourceId: true, createdAt: true, customer: { select: { id: true, name: true } }, actor: { select: { firstName: true, lastName: true, email: true } } },
            orderBy: { createdAt: 'desc' }, take: 15,
          })
        : null,
    ]);
    // ── Named computers ─────────────────────────────────────────────────────
    // 0.150 (§142): the few visible computers a flag, an alert, an action or a
    // session names, read once by id inside `visible` (never widened), with
    // the flagged ones already read above.
    const epById = new Map<string, { id: string; name: string; hostname: string | null; isOnline: boolean; lastSeenAt: Date | null; platform: string | null; customer: Biz | null; site: Ref | null }>(
      flagged.map((e) => [e.id, e]),
    );
    const need = [...new Set([
      ...alertByDevice.map((g) => g.endpointId), ...rebootAlerts.map((r) => r.endpointId), ...badTargets.map((t) => t.endpointId), ...mine.map((m) => m.endpointId),
    ].filter((id): id is string => !!id && seen.has(id) && !epById.has(id)))];
    if (visible && need.length) {
      const rows = await this.prisma.endpoint.findMany({
        where: { AND: [visible, { id: { in: need } }] },
        select: { id: true, name: true, hostname: true, isOnline: true, lastSeenAt: true, platform: true, customerId: true, siteId: true },
      });
      for (const e of await withBusinessAndSite(this.prisma, rows)) epById.set(e.id, e);
    }

    for (const g of alertByDevice) {
      if (!g.endpointId) continue;
      const w = g.severity === 'CRITICAL' ? 4 : g.severity === 'WARNING' ? 2 : 0;
      if (w) flag(g.endpointId, w * g._count, `${g._count} ${g.severity.toLowerCase()} alert${g._count === 1 ? '' : 's'}`);
    }
    const restartIds = new Set(restart.map((r) => r.device.id));
    const rebootAlertIds = new Set<string>();
    for (const r of rebootAlerts) {
      if (!r.endpointId) continue;
      rebootAlertIds.add(r.endpointId);
      const e = epById.get(r.endpointId);
      if (e && !restartIds.has(e.id)) {
        restart.push({ device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, source: 'alert', evidenceAt: iso(r.firstSeenAt), stale: false });
        restartIds.add(e.id);
      }
    }
    for (const t of badTargets) flag(t.endpointId, 3, t.status === 'UNKNOWN' ? 'Action outcome unknown' : 'Action failed');
    for (const f of flags) {
      const e = epById.get(f.id);
      if (!e) continue;
      let a = attention.get(f.id);
      if (!a) { a = { device: { id: f.id, name: label(e) }, business: e.customer, score: 0, reasons: [], isOnline: e.isOnline, connectivity: connectivityOf(e.isOnline, e.lastSeenAt, now.getTime()), lastSeenAt: iso(e.lastSeenAt) }; attention.set(f.id, a); }
      a.score += f.score;
      a.reasons.push(f.reason);
    }

    const recentDevices: { id: string; name: string; business: Biz | null; isOnline: boolean; connectivity: Connectivity; lastSeenAt: string | null; lastSessionAt: string }[] = [];
    for (const s of mine) {
      const e = s.endpointId ? epById.get(s.endpointId) : undefined;
      if (!e || recentDevices.some((d) => d.id === e.id)) continue;
      recentDevices.push({ id: e.id, name: label(e), business: e.customer, isOnline: e.isOnline, connectivity: connectivityOf(e.isOnline, e.lastSeenAt, now.getTime()), lastSeenAt: iso(e.lastSeenAt), lastSessionAt: s.createdAt.toISOString() });
      if (recentDevices.length >= 6) break;
    }

    // ── Customers affected ──────────────────────────────────────────────────
    type Affected = { business: Biz; critical: number; warning: number; outages: number; offline: number; failedActions: number };
    const affected = new Map<string, Affected>();
    const names = new Map<string, string>();
    for (const e of epById.values()) if (e.customer) names.set(e.customer.id, e.customer.name);
    for (const o of outages) if (o.customer) names.set(o.customer.id, o.customer.name);
    const missing = [...new Set(alertByBiz.map((g) => g.customerId).filter((id): id is string => !!id && !names.has(id)))];
    if (missing.length) for (const c of await this.prisma.customer.findMany({ where: { id: { in: missing } }, select: { id: true, name: true } })) names.set(c.id, c.name);
    const bump = (id: string | null | undefined, k: keyof Omit<Affected, 'business'>, n = 1) => {
      if (!id) return;
      let a = affected.get(id);
      if (!a) { a = { business: { id, name: names.get(id) ?? 'Unknown customer' }, critical: 0, warning: 0, outages: 0, offline: 0, failedActions: 0 }; affected.set(id, a); }
      a[k] += n;
    };
    for (const g of alertByBiz) {
      if (g.severity === 'CRITICAL') bump(g.customerId, 'critical', g._count);
      if (g.severity === 'WARNING') bump(g.customerId, 'warning', g._count);
    }
    for (const o of outages) bump(o.customer?.id, 'outages');
    for (const [id, n] of offlineByBiz) bump(id, 'offline', n);
    for (const t of badTargets) bump(t.job.customer.id, 'failedActions');
    const customers = [...affected.values()].sort((a, b) =>
      b.outages - a.outages || b.critical - a.critical || b.failedActions - a.failedActions || b.warning - a.warning || b.offline - a.offline || a.business.name.localeCompare(b.business.name));

    // ── Work on next ────────────────────────────────────────────────────────
    // 0.165 (§156): every row carries its site, the devices it covers, its
    // evidence's freshness, who is expected to act and the next step this
    // person may take (null when they may not). The new causes come from
    // QueueCausesService, each through its own page's rule and only for
    // someone who can act; queue.ts (pure) groups and ranks them.
    const items: QueueItem[] = [];
    const dev = (e: { id: string; name: string; hostname: string | null } | null) => (e ? { id: e.id, name: e.hostname || e.name } : null);
    const siteOf = (id: string | null | undefined) => (id ? epById.get(id)?.site ?? null : null);
    const nowMs = now.getTime();
    // An alert's fact is the agent's report: current while the device checks in (alert-questions.ts, §97).
    const alertEvidence = (endpointId: string | null, lastSeenAt: Date) => {
      const e = endpointId ? epById.get(endpointId) : undefined;
      return evidenceOf(e ? e.lastSeenAt : lastSeenAt, HEARTBEAT_STALE_MS, now);
    };
    const ack: NextAction = { label: 'Acknowledge', href: '/alerts' };
    for (const o of outages) {
      if (o.state !== 'OPEN' || o.suppressed) continue;
      items.push({
        key: `alert:${o.id}`, kind: 'site_outage', severity: 'critical', title: o.title,
        reason: `${o._count.children} device${o._count.children === 1 ? '' : 's'} at ${o.site?.name ?? 'one site'} stopped reporting together ${age(o.firstSeenAt, now)} ago: one site problem, so it comes first and its devices are not listed separately.`,
        business: o.customer, site: o.site, device: null, affected: o._count.children, since: o.firstSeenAt.toISOString(),
        // The outage's fact is the devices' silence: last observed when the alert was last seen.
        evidence: evidenceOf(o.lastSeenAt, HEARTBEAT_STALE_MS, now), owner: UNASSIGNED,
        next: { ...ack, href: `/alerts?alert=${encodeURIComponent(o.id)}` }, href: `/alerts?alert=${encodeURIComponent(o.id)}`,
      });
    }
    for (const a of openAlerts) {
      const sev = a.severity.toLowerCase() as 'critical' | 'warning' | 'info';
      items.push({
        key: `alert:${a.id}`, kind: 'alert', severity: sev, title: a.title,
        reason: `${a.severity === 'CRITICAL' ? 'Critical' : a.severity === 'WARNING' ? 'Warning' : 'Info'} alert, open ${age(a.firstSeenAt, now)} and not acknowledged${a.occurrences > 1 ? `; seen ${a.occurrences} times` : ''}.`,
        business: a.customer, site: a.site ?? siteOf(a.endpointId), device: dev(a.endpoint), affected: a.endpoint ? 1 : 0, since: a.firstSeenAt.toISOString(),
        evidence: alertEvidence(a.endpointId, a.lastSeenAt), owner: UNASSIGNED,
        // Anyone who sees an alert may acknowledge it (MonitoringAdminService.acknowledge: alertFor only).
        next: { ...ack, href: `/alerts?alert=${encodeURIComponent(a.id)}` },
        href: a.endpoint ? `/endpoints/${a.endpoint.id}?tab=monitoring` : `/alerts?alert=${encodeURIComponent(a.id)}`,
      });
    }
    // Who asked for each failed plan: the owner of its follow-up.
    const requesters = new Map((await (async () => {
      const ids = [...new Set(badTargets.map((t) => t.job.requestedById).filter((x): x is string => !!x))];
      return ids.length ? this.prisma.user.findMany({ where: { id: { in: ids } }, select: { id: true, firstName: true, lastName: true, email: true } }) : [];
    })()).map((u) => [u.id, u]));
    const ownerOf = (id: string | null): Owner => {
      const u = id ? requesters.get(id) : undefined;
      return u ? { kind: 'person', name: person(u)! } : UNASSIGNED;
    };
    // ActionsService.mayManage: the requester, the customer's Business Owner or a Platform Admin reconcile and re-request.
    const managesJob = (j: { requestedById: string | null; customerId: string }) => actor.isPlatformAdmin || j.requestedById === actor.userId
      || (!actor.technician && !actor.machine && actor.businessId === j.customerId && owner);
    for (const t of badTargets) {
      const e = epById.get(t.endpointId);
      const what = actionTitle(t.job.actionId, t.job.actionVersion);
      const when = t.resultAt ?? t.updatedAt;
      const href = t.job.deploymentId ? `/patching/${t.job.deploymentId}` : `/endpoints/${t.endpointId}?tab=actions`;
      const mine = managesJob(t.job);
      const base = {
        business: t.job.customer, site: siteOf(t.endpointId), device: e ? { id: e.id, name: label(e) } : null, affected: 1, since: when.toISOString(),
        evidence: recordedAt(when, now), owner: ownerOf(t.job.requestedById),
        group: `job:${t.job.id}:${t.status === 'UNKNOWN' ? 'unknown' : 'failed'}`,
        groupHref: t.job.deploymentId ? `/patching/${t.job.deploymentId}` : scopedHref('/automation/tasks', scope, { state: 'problem' }),
      };
      items.push(t.status === 'UNKNOWN'
        ? {
            ...base, key: `target:${t.id}`, kind: 'action_uncertain', severity: 'warning', title: `${what}: outcome unknown`,
            reason: `The device has not said whether it ran (${age(when, now)}). New requests for this action on it are blocked until someone records what they found.`,
            href: `/endpoints/${t.endpointId}?tab=actions`,
            next: mine ? { label: 'Record what happened', href: `/endpoints/${t.endpointId}?tab=actions` } : null,
            groupNext: mine ? { label: 'Record what happened', href: base.groupHref } : null,
          }
        : {
            ...base, key: `target:${t.id}`, kind: 'action_failed', severity: 'warning', title: `${what}: ${t.status === 'FAILED' ? 'failed' : t.status === 'REFUSED_BY_ENDPOINT' ? 'refused by the device' : 'did not run'}`,
            reason: `Approved, sent, and not done ${age(when, now)} ago${t.statusReason ? `: ${clip(t.statusReason, 120)}` : ''}.`,
            href,
            next: mine ? { label: 'Open the action', href } : null,
            groupNext: mine ? { label: 'Open the action', href: base.groupHref } : null,
          });
    }
    if (rollFails) {
      const byRollout = new Map<string, { name: string; status: string; n: number; since: Date; last: Date }>();
      for (const j of rollFails) {
        const r = byRollout.get(j.rolloutId) ?? { name: j.rollout.name, status: j.rollout.status, n: 0, since: j.updatedAt, last: j.updatedAt };
        r.n++; if (j.updatedAt < r.since) r.since = j.updatedAt; if (j.updatedAt > r.last) r.last = j.updatedAt;
        byRollout.set(j.rolloutId, r);
      }
      for (const [id, r] of byRollout) {
        items.push({
          key: `rollout:${id}`, kind: 'rollout_failed', severity: 'warning', title: `Client rollout "${r.name}": ${r.n} failed`,
          reason: `${r.n} device${r.n === 1 ? '' : 's'} failed to install the client update in the last 7 days${r.status === 'PAUSED' ? '; the rollout is paused' : ''}.`,
          business: null, site: null, device: null, affected: r.n, since: r.since.toISOString(),
          evidence: recordedAt(r.last, now), owner: { kind: 'role', name: 'Platform Admin' },
          // Rollouts are a Platform Admin's, and so is this row (rollFails is read only for one).
          next: { label: 'Open the rollout', href: `/admin/rollouts/${id}` }, href: `/admin/rollouts/${id}`,
        });
      }
    }
    // 0.165 (ux.queue-reboot-overdue): the last boot of each device with a pending restart, to tell overdue from pending.
    const restartScan = restart.filter((r) => r.source === 'scan' && !r.stale && !rebootAlertIds.has(r.device.id));
    // 0.199 (perf.dashboard-large): the two reads are independent, so side by side.
    const [bootRows, canRestart] = await Promise.all([
      restartScan.length ? this.prisma.endpointInventory.findMany({ where: { endpointId: { in: restartScan.map((r) => r.device.id) } }, select: { endpointId: true, lastBootAt: true } }) : [],
      this.causes.requestable(actor, restartScan.map((r) => r.device.id)),
    ]);
    const boots = new Map(bootRows.map((b) => [b.endpointId, b.lastBootAt]));
    for (const r of restartScan) {
      // A REBOOT_PENDING alert is already an item; stale evidence is not a reason to act.
      const boot = boots.get(r.device.id) ?? null;
      const overdue = !!boot && nowMs - boot.getTime() > REBOOT_OVERDUE_DAYS * 86_400_000;
      const may = canRestart.has(r.device.id);
      const listHref = scopedHref('/endpoints', null, { restartPending: 'true', businessId: r.business?.id, siteId: r.site?.id });
      items.push({
        key: `restart:${r.device.id}`, kind: overdue ? 'reboot_overdue' : 'restart_pending', severity: overdue ? 'warning' : 'info',
        title: `${r.device.name}: restart ${overdue ? 'overdue' : 'pending'}`,
        reason: overdue
          ? `The last update scan (${r.evidenceAt ? `${age(r.evidenceAt, now)} old` : 'age unknown'}) says ${restartPendingSentence(epById.get(r.device.id)?.platform)}, and the device last started ${age(boot!, now)} ago (more than ${REBOOT_OVERDUE_DAYS} days); updates do not finish until it restarts.`
          : `The last update scan (${r.evidenceAt ? `${age(r.evidenceAt, now)} old` : 'age unknown'}) says ${restartPendingSentence(epById.get(r.device.id)?.platform)}; updates do not finish until it happens.`,
        business: r.business, site: r.site ?? null, device: r.device, affected: 1, since: (overdue ? boot!.toISOString() : r.evidenceAt) ?? now.toISOString(),
        evidence: evidenceOf(r.evidenceAt, STALE_AFTER_MS, now), owner: UNASSIGNED,
        // Scheduling a restart is an approved action (windows.reboot.schedule): the access policy's actions:request rule.
        next: may ? { label: 'Schedule a restart', href: `/endpoints/${r.device.id}?tab=actions` } : null,
        href: `/endpoints/${r.device.id}?tab=patches`,
        group: `${overdue ? 'reboot' : 'restart'}:${r.business?.id ?? '-'}:${r.site?.id ?? '-'}`, groupHref: listHref,
        groupNext: { label: 'Open the devices', href: listHref },
      });
    }
    // The 0.165 causes and every approval queue (started above, beside the figures).
    items.push(...await causesRead);
    // 0.167 (§158): a site or My devices narrows the queue to the devices left in `visible` (queue.ts narrowQueue).
    const queue = rankQueue(narrowQueue(items, { siteId, deviceIds: narrowed ? seen : null }), QUEUE_LIMIT);
    // The sites this person can see in the scope, for the site filter: named only through baseVisible.
    // 0.197.4 (perf.dashboard-large): grouped in the database. Prisma's
    // `distinct` read every visible computer (25,000 at the benchmark) and
    // removed duplicates in JavaScript; a site belongs to one customer, so the
    // pairs are the sites. Past 500 sites the 500 are now the first by id, not
    // whichever 500 the read happened to return.
    // 0.199: started after the figures, beside everything since; awaited here.
    const sites = (await sitesRead)
      .filter((r) => r.site)
      .map((r) => ({ id: r.site!.id, name: r.site!.name, business: r.customer }))
      .sort((a, b) => (a.business?.name ?? '').localeCompare(b.business?.name ?? '') || a.name.localeCompare(b.name));

    const sessionView = (s: (typeof liveSessions)[number]) => ({
      id: s.id, status: s.status, connected: s.status === 'SESSION_STARTED', isAdHoc: s.isAdHoc,
      // 0.91 (P1-5): a signal is a signal; updatedAt (any write) is not one, so it is not offered as one.
      startedAt: s.createdAt.toISOString(), lastSignalAt: iso(s.lastSignalAt), statusSource: s.statusSource,
      technician: person(s.technician), device: dev(s.endpoint), business: s.customer,
    });
    const jobView = (j: (typeof inFlight)[number]) => ({
      id: j.id, title: actionTitle(j.actionId, j.actionVersion), status: j.status, targets: j._count.targets, createdAt: j.createdAt.toISOString(),
      dispatchedAt: iso(j.dispatchedAt), business: j.customer, device: j._count.targets === 1 ? dev(j.endpoint) : null,
      href: j.deploymentId ? `/patching/${j.deploymentId}` : `/endpoints/${j.endpoint.id}?tab=actions`,
    });

    return {
      generatedAt: now.toISOString(),
      scope: scope ? 'business' : 'platform',
      businessId: scope,
      devices: visible
        ? {
            // online: checking in. agentSilent: reachable (RustDesk), agent silent. reachable = the two.
            total, online, agentSilent, reachable: online + agentSilent, offline: total - online - agentSilent,
            agentSilentAfterMinutes: AGENT_SILENT_MS / 60_000,
            offlineList: offline.slice(0, 8),
          }
        : null,
      alerts: active
        ? {
            open: sum((r) => r.state === 'OPEN'), acknowledged: sum((r) => r.state === 'ACKNOWLEDGED'),
            critical: sum((r) => live(r) && r.severity === 'CRITICAL'), warning: sum((r) => live(r) && r.severity === 'WARNING'), info: sum((r) => live(r) && r.severity === 'INFO'),
            criticalOpen: sum((r) => live(r) && r.severity === 'CRITICAL' && r.state === 'OPEN'),
            suppressed: sum((r) => r.suppressed),
            outages: outages.map((o) => ({ id: o.id, title: o.title, state: o.state, suppressed: o.suppressed, site: o.site, business: o.customer, devices: o._count.children, since: o.firstSeenAt.toISOString() })),
          }
        : null,
      // 0.55: null without monitoring:alerts, as `alerts` is.
      recentAlerts: active
        ? {
            monitorsConfigured,
            list: recentAlerts.map((a) => ({
              id: a.id, title: a.title, severity: a.severity, state: a.state, kind: a.kind, suppressed: a.suppressed,
              since: a.firstSeenAt.toISOString(), business: a.customer, device: dev(a.endpoint),
              ticket: a.autoTicket?.status === 'sent' ? { ref: a.autoTicket.ref, url: a.autoTicket.url } : null,
              href: `/alerts?alert=${encodeURIComponent(a.id)}`,
            })),
          }
        : null,
      restart: visible ? { devices: restart.length, list: restart.slice(0, 10) } : null,
      warranty: visible ? { ...warranty, total } : null,
      // 0.326 (§352): drawn by the dashboard only when `ended` is above zero.
      osSupport: visible ? osSupportCounts : null,
      patch: visible
        ? {
            definition: PATCH_COMPLIANCE_DEFINITION,
            staleAfterHours: STALE_AFTER_MS / 3_600_000,
            ...patch,
            newestScanAt: iso(patch.newestScanAt), oldestFreshScanAt: iso(patch.oldestFreshScanAt),
            compliancePercent: patch.fresh ? Math.round((patch.upToDate / patch.fresh) * 100) : null,
            coveragePercent: patch.total ? Math.round((patch.fresh / patch.total) * 100) : null,
          }
        : null,
      actions: jobVisible
        ? {
            awaitingApproval: awaiting.length,
            failed: badTargets.filter((t) => t.status !== 'UNKNOWN').length,
            uncertain: badTargets.filter((t) => t.status === 'UNKNOWN').length,
            inFlight: inFlight.map(jobView),
          }
        : null,
      patchDeployments: visible
        ? visibleDeployments.map((d) => ({ id: d.id, name: d.name, status: d.status, pausedReason: clip(d.pausedReason), business: d.customer, createdAt: d.createdAt.toISOString() }))
        : null,
      sessions: sessionWhere ? { live: liveSessions.map(sessionView), liveAfterHours: SESSION_LIVE_MS / 3_600_000 } : null,
      acknowledged: active
        ? acknowledged.map((a) => ({
            id: a.id, title: a.title, severity: a.severity, business: a.customer, device: dev(a.endpoint),
            acknowledgedAt: iso(a.acknowledgedAt), by: a.acknowledgedById ? ackUsers.get(a.acknowledgedById) ?? null : null,
            href: a.endpoint ? `/endpoints/${a.endpoint.id}?tab=monitoring` : '/alerts',
          }))
        : null,
      customers,
      attention: [...attention.values()].sort((a, b) => b.score - a.score || a.device.name.localeCompare(b.device.name)).slice(0, QUEUE_LIMIT),
      recentDevices: visible ? recentDevices : null,
      activity: activity
        ? activity.map((r) => ({
            id: r.id, action: r.action, label: ACTIVITY_LABEL[r.action] ?? r.action.toLowerCase().replace(/_/g, ' '),
            at: r.createdAt.toISOString(), actor: person(r.actor), business: r.customer,
            href: r.resource === 'endpoint' && r.resourceId ? `/endpoints/${r.resourceId}`
              : r.resource === 'monitor_alert' ? '/alerts'
                : r.resource === 'patch_deployment' && r.resourceId ? `/patching/${r.resourceId}`
                  : r.resource === 'session' || r.resource === 'support_session' ? '/sessions' : null,
          }))
        : null,
      queue: { items: queue.items, total: queue.total },
      // 0.165 (ux.queue-links): every KPI and "View all" target as a URL that keeps this
      // scope. Each target page reads businessId and passes it to its own API, which
      // applies its own permissions (resolveScope), so a link never widens anything.
      //
      // 0.167 (§158, ux.home-links-narrowed): a narrowed view (a site, My devices)
      // carries `nar` to every target that reads it: the device list (siteId,
      // mine), alerts (siteId) and tasks (siteId, mine). Where a target cannot
      // express My devices (alerts) the link is the device list with the same
      // filter; where it cannot express a site or My devices at all (the patch
      // compliance and warranty reports) it is the device list filtered the
      // way the figure counts. Sessions and activity are never narrowed, so
      // their links keep only the customer.
      links: {
        devices: scopedHref('/endpoints', scope, { ...nar }),
        criticalAlerts: active ? (view === 'mine'
          ? scopedHref('/endpoints', scope, { ...nar, alerts: 'critical' })
          : scopedHref('/alerts', scope, { ...nar, state: 'open', severity: 'critical' })) : null,
        alerts: active ? (view === 'mine' ? scopedHref('/endpoints', scope, { ...nar, alerts: 'any' }) : scopedHref('/alerts', scope, { ...nar })) : null,
        restartPending: visible ? scopedHref('/endpoints', scope, { ...nar, restartPending: 'true' }) : null,
        patchCompliance: visible ? (narrowed ? scopedHref('/endpoints', scope, { ...nar, patches: 'pending' }) : scopedHref('/reports/patch-compliance', scope)) : null,
        osSupport: visible ? scopedHref('/endpoints', scope, { ...nar, osSupport: 'ended' }) : null,
        warranty: visible ? (narrowed ? scopedHref('/endpoints', scope, { ...nar, warranty: 'd30' }) : scopedHref('/reports/warranty', scope)) : null,
        failedActions: jobVisible ? scopedHref('/automation/tasks', scope, { ...nar, state: 'problem' }) : null,
        approvals: jobVisible ? scopedHref('/automation/tasks', scope, { ...nar, state: 'approval' }) : null,
        inProgress: jobVisible ? scopedHref('/automation/tasks', scope, { ...nar, state: 'in_flight' }) : null,
        sessions: sessionWhere ? scopedHref('/sessions', scope) : null,
        activity: activity ? scopedHref('/audit', scope) : null,
        queueAll: visible ? scopedHref('/endpoints', scope, { ...nar, sort: 'health', dir: 'desc' }) : null,
      },
      // 0.167 (§158): what narrowed this answer, and the sites a site filter may name.
      filters: { view, siteId, sites: baseVisible ? sites : null },
    };
  }
}
