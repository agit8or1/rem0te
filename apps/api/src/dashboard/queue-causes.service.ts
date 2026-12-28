import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import type { PatchDeployment, Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { withBusinessAndSite, type Ref } from '../common/related';
import { criticalFindings } from '../reports/fleet-sql';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { SecurityComplianceService } from '../security-center/security-compliance.service';
import { SecurityExceptionsService } from '../security-center/security-exceptions.service';
import { CONTROLS, effectiveStatus } from '../security-center/controls';
import { assessedPlatform } from '../security-center/posix-facts';
import { deviceExposure, feedState, SCAN_STALE_MS, type FeedState } from '../security-center/vulnerabilities';
import { kevHold } from '../security-center/kev-exposure';
import { driftAlertVerdict, DRIFT_HOURS, DRIFT_VISIT_FRESH_MS } from '../monitoring/drift-alerts';
import { OffboardingService } from '../offboarding/offboarding.service';
import { PendingApprovalsService } from '../pending-approvals/pending-approvals.service';
import type { PendingKind } from '../pending-approvals/model';
import { PatchingService } from '../patching/patching.service';
import { age, evidenceOf, recordedAt, scopedHref, UNASSIGNED, type NextAction, type Owner, type QueueItem } from './queue';

/** An exception is in the queue from this many days before it expires (§125's first reminder). */
export const EXCEPTION_EXPIRING_DAYS = 14;
/** At most this many rows read per cause, before grouping. The queue shows QUEUE_LIMIT. */
export const CAUSE_READ_MAX = 2_000;
/** A device whose security findings are older than this has stale coverage: controls.ts' freshness limit (four days). */
const FINDING_FRESH_MS = CONTROLS[0].freshnessMs;
const DAY_MS = 86_400_000;

const CRITICAL = CONTROLS.filter((c) => c.critical);
const CRITICAL_IDS = CRITICAL.map((c) => c.id);
const label = (e: { name: string; hostname: string | null }) => e.hostname || e.name;
const person = (u: { firstName: string | null; lastName: string | null; email: string } | null | undefined): Owner =>
  (u ? { kind: 'person', name: [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email } : UNASSIGNED);
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The context every cause is read in: the dashboard's own scope, already resolved (403 before anything is read). */
export interface CauseContext {
  actor: ActorContext;
  /** The business the dashboard is scoped to, or null (a Platform Admin's every customer). */
  scope: string | null;
  now: Date;
}

/**
 * The work queue's 0.165 causes (§156, ux.queue-*). Read-only: every read is
 * a findMany, groupBy or a service read that writes nothing, and nothing
 * here audits, logs or sends.
 *
 * **Every cause reads through the rule of its own page**, never a wider one:
 *
 *   kev_exposure       the Security & Compliance Center's scope() (security:view,
 *                      endpointVisibilityWhere AND the grant carrying it) and
 *                      §129's hold rule: the KEV feed on and fresh, the
 *                      device's exposure decided (kevHold null). A hold is not
 *                      a row.
 *   policy_drift       the Center's scope(), and §125's own verdict
 *                      (driftAlertVerdict 'breach': not compliant or in
 *                      conflict past the default grace period, from a score
 *                      sweep visit inside DRIFT_VISIT_FRESH_MS).
 *   exception_expiring the Center's scope() for a computer's exception, the
 *                      customer for a wider one; open, expiring within 14 days.
 *   rotation_overdue   OffboardingService.unresolvedRotations({ overdue }), the
 *                      Offboarding page's own read (endpointVisibilityWhere);
 *                      and (0.205, §199) failedAutoRotations, a rotation after
 *                      use the sweep gave up on, through the same visibility.
 *   coverage_stale     the Center's scope(); a critical control of the device's
 *                      own platform whose finding is unknown or stale.
 *   ring_blocked       a deployment every computer of which is visible (the
 *                      dashboard's existing rule), through PatchingService's
 *                      read-only blockedRings.
 *   approval_waiting   PendingApprovalsService.forQueue: each queue through its
 *                      own page's rule.
 *
 * **And only for someone who can take the next step** (the "can act" rule):
 * installing a KEV fix is requesting an action on that computer
 * (`requestable`, the access policy's actions:request rule); drift and an
 * expiring exception are security:configure on that computer or the whole
 * customer (SecurityExceptionsService.configurable / mayWiden); an overdue
 * rotation is computers:edit on that computer (the rotate-credential route);
 * stale coverage is running the security checks, which security:view over a
 * visible computer already allows (diagnostics runs are computers:view); a
 * blocked ring is the deployment's creator, the customer's Business Owner or
 * a Platform Admin (PatchingService.mayManage); an approval is
 * PendingApprovalsService's mayAct. Someone who may see but not act gets no
 * row for these causes.
 */
@Injectable()
export class QueueCausesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly center: SecurityComplianceService,
    private readonly exceptions: SecurityExceptionsService,
    private readonly offboarding: OffboardingService,
    private readonly approvals: PendingApprovalsService,
    private readonly patching: PatchingService,
  ) {}

  /** The Center's own scope, or null for someone it refuses (no security:view): no security cause, never an error. */
  async securityWhere(c: CauseContext): Promise<Prisma.EndpointWhereInput | null> {
    if (!this.acl.can(c.actor, CAP.SECURITY_VIEW)) return null;
    try {
      return (await this.center.scope(c.actor, { customerId: c.scope, siteId: null })).where;
    } catch (e) {
      if (e instanceof ForbiddenException || e instanceof NotFoundException) return null;
      throw e;
    }
  }

  /**
   * The computers among `ids` this person may request an approved action on:
   * the access policy's rule (evaluateActionAccess) without its per-request
   * parts. A technician needs a grant carrying actions:request that covers
   * the computer; anyone else in their own business needs actions:request or
   * to be its Business Owner; a Platform Admin always. Conservative: a
   * preset's fix-request eligibility is not counted, so a link is never shown
   * that the request would refuse (the request is still checked in full).
   */
  async requestable(actor: ActorContext, ids: string[]): Promise<Set<string>> {
    if (!ids.length) return new Set();
    let where: Prisma.EndpointWhereInput;
    if (actor.isPlatformAdmin) where = {};
    else if (actor.machine) return new Set();
    else if (actor.technician) where = this.acl.endpointRestrictionWhere(actor, CAP.ACTIONS_REQUEST);
    else if (this.acl.can(actor, CAP.ACTIONS_REQUEST) || this.acl.isBusinessOwner(actor)) where = { customerId: actor.businessId ?? '__none__' };
    else return new Set();
    const rows = await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor), where, { id: { in: [...new Set(ids)] } }] }, select: { id: true } });
    return new Set(rows.map((r) => r.id));
  }

  /** The computers among `ids` this person may edit (computers:edit, through a grant carrying it for a technician). */
  async editable(actor: ActorContext, ids: string[]): Promise<Set<string>> {
    if (!ids.length || !this.acl.can(actor, CAP.COMPUTERS_EDIT) || actor.machine) return new Set();
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), this.acl.endpointRestrictionWhere(actor, CAP.COMPUTERS_EDIT), { id: { in: [...new Set(ids)] } }] },
      select: { id: true },
    });
    return new Set(rows.map((r) => r.id));
  }

  private async devices(where: Prisma.EndpointWhereInput, ids: string[]) {
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [where, { id: { in: [...new Set(ids)] } }] },
      select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, agentVersion: true, lastSeenAt: true },
    });
    return new Map((await withBusinessAndSite(this.prisma, rows)).map((e) => [e.id, e]));
  }

  async all(c: CauseContext, sec: Prisma.EndpointWhereInput | null, deployments: (PatchDeployment & { customer: Ref })[]): Promise<QueueItem[]> {
    const parts = await Promise.all([
      sec ? this.kev(c, sec) : [],
      sec ? this.drift(c, sec) : [],
      sec ? this.expiring(c, sec) : [],
      sec ? this.coverage(c, sec) : [],
      this.rotations(c),
      this.rings(c, deployments),
      this.pendingApprovals(c),
    ]);
    return parts.flat();
  }

  // ── Known-exploited vulnerabilities (§128, §129) ───────────────────────────

  async kev(c: CauseContext, sec: Prisma.EndpointWhereInput): Promise<QueueItem[]> {
    const now = c.now.getTime();
    const setting = await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } });
    const feed: FeedState = setting ? feedState({ enabled: setting.enabled, lastSuccessAt: setting.lastSuccessAt?.getTime() ?? null }, now) : 'off';
    // The feed off or not fresh holds every device (kevHold): nothing is a row.
    if (feed !== 'fresh') return [];
    const newest = await this.prisma.securityKevExposureChange.findMany({
      where: { endpoint: sec },
      orderBy: [{ endpointId: 'asc' }, { cveId: 'asc' }, { at: 'desc' }, { id: 'desc' }], distinct: ['endpointId', 'cveId'],
      select: { endpointId: true, cveId: true, exposed: true, at: true, ransomware: true }, take: CAUSE_READ_MAX * 5,
    });
    const open = new Map<string, { cves: string[]; since: Date; ransomware: boolean }>();
    for (const r of newest) {
      if (!r.exposed) continue;
      const o = open.get(r.endpointId) ?? { cves: [], since: r.at, ransomware: false };
      o.cves.push(r.cveId); if (r.at < o.since) o.since = r.at; o.ransomware ||= r.ransomware === true;
      open.set(r.endpointId, o);
    }
    if (!open.size) return [];
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [sec, { id: { in: [...open.keys()] } }] },
      select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, agentVersion: true, inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } } },
      take: CAUSE_READ_MAX,
    });
    const can = await this.requestable(c.actor, rows.map((r) => r.id));
    const out: QueueItem[] = [];
    for (const e of await withBusinessAndSite(this.prisma, rows)) {
      if (!can.has(e.id)) continue;
      const scannedAt = e.inventory?.updatesCheckedAt ?? null;
      const exposure = deviceExposure({ platform: e.platform, agentVersion: e.agentVersion, scannedAt: scannedAt?.getTime() ?? null, pendingUpdates: e.inventory?.pendingUpdates ?? null }, now);
      // Not decided now (no agent version, too old, no scan, a stale scan): held, so not a row.
      if (kevHold(feed, exposure) !== null) continue;
      const o = open.get(e.id)!;
      const cves = o.cves.sort();
      out.push({
        key: `kev:${e.id}`, kind: 'kev_exposure', severity: 'critical',
        title: `${label(e)}: ${plural(cves.length, 'known-exploited vulnerability', 'known-exploited vulnerabilities')}`,
        reason: `Windows Update still offers this device updates that fix ${cves.slice(0, 3).join(', ')}${cves.length > 3 ? ` and ${cves.length - 3} more` : ''}, on CISA's Known Exploited Vulnerabilities list${o.ransomware ? ' (known ransomware use)' : ''}, from a current scan. Exposed for ${age(o.since, c.now)}.`,
        business: e.customer, site: e.site, device: { id: e.id, name: label(e) }, affected: 1,
        since: o.since.toISOString(), evidence: evidenceOf(scannedAt, SCAN_STALE_MS, c.now), owner: UNASSIGNED,
        next: { label: 'Install the updates', href: `/endpoints/${e.id}?tab=patches` }, href: `/endpoints/${e.id}?tab=security`,
        group: `kev:${e.customer?.id ?? '-'}:${e.site?.id ?? '-'}`,
        groupHref: scopedHref('/security/compliance/vulnerabilities', null, { customerId: e.customer?.id, kev: 'only' }),
        groupNext: { label: 'Open exposed devices', href: scopedHref('/security/compliance/vulnerabilities', null, { customerId: e.customer?.id, kev: 'only' }) },
      });
    }
    return out;
  }

  // ── Security policy drift (§121, §125) ─────────────────────────────────────

  async drift(c: CauseContext, sec: Prisma.EndpointWhereInput): Promise<QueueItem[]> {
    if (!this.acl.can(c.actor, CAP.SECURITY_CONFIGURE)) return [];
    const now = c.now.getTime();
    const newest = await this.prisma.securityPolicyDrift.findMany({
      where: { endpoint: sec },
      orderBy: [{ endpointId: 'asc' }, { policyId: 'asc' }, { at: 'desc' }, { id: 'desc' }], distinct: ['endpointId', 'policyId'],
      select: { endpointId: true, policyId: true, toState: true, at: true, revision: true, policy: { select: { name: true } } }, take: CAUSE_READ_MAX * 5,
    });
    const bad = newest.filter((r) => r.toState === 'not_compliant' || r.toState === 'conflict');
    if (!bad.length) return [];
    const ids = [...new Set(bad.map((r) => r.endpointId))];
    const [visits, devs, can] = await Promise.all([
      this.prisma.endpointScoreDaily.groupBy({ by: ['endpointId'], where: { endpointId: { in: ids } }, _max: { computedAt: true } }),
      this.devices(sec, ids),
      this.exceptions.configurable(c.actor, ids),
    ]);
    const visited = new Map(visits.map((v) => [v.endpointId, v._max.computedAt]));
    const out: QueueItem[] = [];
    for (const r of bad) {
      const e = devs.get(r.endpointId);
      if (!e || !can.has(e.id)) continue;
      const at = visited.get(e.id) ?? null;
      // §125's own verdict: only a breach (past the default grace, from a fresh visit) is significant. A hold is not a row.
      const v = driftAlertVerdict({ name: label(e), policyId: r.policyId, state: r.toState, since: r.at.getTime(), revision: r.revision, visitedAt: at?.getTime() ?? null, now, hours: DRIFT_HOURS.def, conflicts: true });
      if (v.verdict !== 'breach') continue;
      const href = scopedHref('/security/compliance/policies', null, { customerId: e.customer?.id, policy: r.policyId });
      out.push({
        key: `drift:${e.id}:${r.policyId}`, kind: 'policy_drift', severity: 'warning',
        title: `${label(e)}: ${r.toState === 'conflict' ? 'policy settings in conflict' : 'not compliant'} with "${r.policy.name}"`,
        reason: r.toState === 'conflict'
          ? `Two assignments of this security policy disagree, so the device cannot be judged; in conflict for ${age(r.at, c.now)}.`
          : `A setting the security policy requires fails on this device, from current evidence and with no exception holding, for ${age(r.at, c.now)} (past the ${DRIFT_HOURS.def}-hour grace period).`,
        business: e.customer, site: e.site, device: { id: e.id, name: label(e) }, affected: 1,
        since: r.at.toISOString(), evidence: evidenceOf(at, DRIFT_VISIT_FRESH_MS, c.now), owner: UNASSIGNED,
        next: { label: 'Open the policy', href }, href: `/endpoints/${e.id}?tab=security`,
        group: `drift:${r.policyId}:${e.site?.id ?? e.customer?.id ?? '-'}`, groupHref: href, groupNext: { label: 'Open the policy', href },
      });
    }
    return out;
  }

  // ── Exceptions expiring (§117, §125) ───────────────────────────────────────

  async expiring(c: CauseContext, sec: Prisma.EndpointWhereInput): Promise<QueueItem[]> {
    if (!this.acl.can(c.actor, CAP.SECURITY_CONFIGURE)) return [];
    const until = new Date(c.now.getTime() + EXCEPTION_EXPIRING_DAYS * DAY_MS);
    // A computer's exception through the Center's scope; a group's or the customer's through the customer the scope reaches.
    const customers = await this.prisma.endpoint.findMany({ where: sec, select: { customerId: true }, distinct: ['customerId'] });
    const inScope = customers.map((x) => x.customerId).filter((x): x is string => !!x);
    if (!inScope.length) return [];
    const rows = await this.prisma.securityException.findMany({
      where: {
        endedAt: null, expiresAt: { gt: c.now, lte: until }, customerId: { in: inScope },
        OR: [{ scopeKind: 'endpoint', endpointId: { not: null } }, { scopeKind: { not: 'endpoint' } }],
      },
      select: { id: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, customerId: true, expiresAt: true, createdAt: true, createdById: true },
      orderBy: { expiresAt: 'asc' }, take: CAUSE_READ_MAX,
    });
    if (!rows.length) return [];
    const epIds = rows.map((r) => r.endpointId).filter((x): x is string => !!x);
    const [devs, can, users, names] = await Promise.all([
      this.devices(sec, epIds),
      this.exceptions.configurable(c.actor, epIds),
      this.prisma.user.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.createdById))] } }, select: { id: true, firstName: true, lastName: true, email: true } }),
      this.prisma.customer.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.customerId))] } }, select: { id: true, name: true } }),
    ]);
    const byUser = new Map(users.map((u) => [u.id, u]));
    const byCustomer = new Map(names.map((x) => [x.id, x]));
    const out: QueueItem[] = [];
    for (const r of rows) {
      const control = CONTROLS.find((x) => x.id === r.controlId);
      const e = r.endpointId ? devs.get(r.endpointId) : undefined;
      if (r.scopeKind === 'endpoint' ? !e || !can.has(e.id) : !this.exceptions.mayWiden(c.actor, r.customerId)) continue;
      const href = scopedHref('/security/compliance/exceptions', null, { customerId: r.customerId });
      const days = Math.max(0, Math.ceil((r.expiresAt.getTime() - c.now.getTime()) / DAY_MS));
      out.push({
        key: `exception:${r.id}`, kind: 'exception_expiring', severity: days <= 3 ? 'warning' : 'info',
        title: `Security exception expiring in ${plural(days, 'day')}: ${control?.title ?? r.controlId}`,
        reason: `An accepted risk on ${r.scopeKind === 'endpoint' ? 'this device' : r.scopeKind === 'group' ? 'a device group' : 'the whole customer'} ends on ${r.expiresAt.toISOString().slice(0, 10)}. After that the failing control counts against the score again: renew it with a reason, or fix the control.`,
        business: byCustomer.get(r.customerId) ?? null, site: e?.site ?? null, device: e ? { id: e.id, name: label(e) } : null, affected: r.scopeKind === 'endpoint' ? 1 : 0,
        since: r.createdAt.toISOString(), evidence: recordedAt(r.createdAt, c.now), owner: person(byUser.get(r.createdById)),
        next: { label: 'Review the exception', href }, href,
      });
    }
    return out;
  }

  // ── Stale or unknown critical coverage (§114, §115) ────────────────────────

  async coverage(c: CauseContext, sec: Prisma.EndpointWhereInput): Promise<QueueItem[]> {
    const now = c.now.getTime();
    // 0.197.4 (perf.dashboard-large): the Center's computers are chosen through
    // Prisma, ids only, so `sec` stays the one rule; their critical findings and
    // the device columns this rule reads are then one read-only statement
    // (reports/fleet-sql.ts criticalFindings, §142). Before, the
    // findings and then the same computers by an id list were two Prisma reads
    // of every row: about 1.1 s of the overview at 25,000 devices, nearly all
    // of it Prisma turning rows into objects (the database took 0.15 s).
    const secIds = (await this.prisma.endpoint.findMany({ where: sec, select: { id: true } })).map((e) => e.id);
    if (!secIds.length) return [];
    // 0.199 (perf.dashboard-large): the findings come back grouped by computer
    // (one text value instead of 16,668 rows at 25,000 devices), and what is
    // the same for many rows is worked out once: the platform's critical
    // controls, a site's link, the words of an evidence time. Every row, and
    // every word of it, is as before.
    const found = await criticalFindings(this.prisma, secIds, CRITICAL_IDS, CAUSE_READ_MAX * 10);
    if (!found.length) return [];
    const devs = new Map((await withBusinessAndSite(this.prisma, found.map((d) => ({
      id: d.endpointId, name: d.name, hostname: d.hostname, customerId: d.customerId, siteId: d.siteId, platform: d.platform,
    })))).map((e) => [e.id, e]));
    const controlsOf = new Map<string, typeof CRITICAL>();
    const hrefOf = new Map<string, string>();
    const evidenceAt = new Map<number, QueueItem['evidence']>();
    const out: QueueItem[] = [];
    for (const { endpointId: id, findings: fs } of found) {
      const e = devs.get(id);
      const platform = e ? assessedPlatform(e.platform) : null;
      if (!e || !platform) continue;
      let mine = controlsOf.get(platform);
      if (!mine) { mine = CRITICAL.filter((x) => x.platform === platform); controlsOf.set(platform, mine); }
      const gaps = mine.filter((ctl) => {
        const f = fs.find((x) => x.controlId === ctl.id);
        return !f || effectiveStatus(ctl, f.status, f.checkedAt, now) === 'unknown';
      });
      if (!gaps.length) continue;
      const newest = fs.reduce<Date | null>((m, f) => (!m || f.checkedAt > m ? f.checkedAt : m), null);
      const where = `${e.customer?.id ?? ''}\n${e.site?.id ?? ''}`;
      let href = hrefOf.get(where);
      if (href === undefined) {
        href = scopedHref('/security/compliance/findings', null, { customerId: e.customer?.id, siteId: e.site?.id, severity: 'critical', status: 'unknown' });
        hrefOf.set(where, href);
      }
      const t = newest ? newest.getTime() : NaN;
      let evidence = Number.isFinite(t) ? evidenceAt.get(t) : undefined;
      if (!evidence) { evidence = evidenceOf(newest, FINDING_FRESH_MS, c.now); if (Number.isFinite(t)) evidenceAt.set(t, evidence); }
      out.push({
        key: `coverage:${e.id}`, kind: 'coverage_stale', severity: 'info',
        title: `${label(e)}: ${plural(gaps.length, 'critical security check')} unknown`,
        reason: `${gaps.map((g) => g.title).slice(0, 2).join('; ')}${gaps.length > 2 ? ` and ${gaps.length - 2} more` : ''}: no current result (older than ${FINDING_FRESH_MS / DAY_MS} days, or never read). Unknown is never a pass; run the security checks again.`,
        business: e.customer, site: e.site, device: { id: e.id, name: label(e) }, affected: 1,
        since: (newest ?? c.now).toISOString(), evidence, owner: UNASSIGNED,
        next: { label: 'Run the security checks', href: `/endpoints/${e.id}?tab=security` }, href: `/endpoints/${e.id}?tab=security`,
        group: `coverage:${e.customer?.id ?? '-'}:${e.site?.id ?? '-'}`, groupHref: href, groupNext: { label: 'Open the findings', href },
      });
    }
    return out;
  }

  // ── Overdue password rotation (0.162, §153) ────────────────────────────────

  async rotations(c: CauseContext): Promise<QueueItem[]> {
    if (!this.acl.can(c.actor, CAP.COMPUTERS_VIEW) || !this.acl.can(c.actor, CAP.COMPUTERS_EDIT)) return [];
    // Offboarding's own read (endpointVisibilityWhere), narrowed to the overdue ones.
    const rows = await this.offboarding.unresolvedRotations(c.actor, c.scope ?? undefined, { overdue: true });
    // 0.205 (§199): a rotation after use the sweep gave up on is overdue too:
    // the handed-out password still works and nothing will try again.
    const failed = await this.offboarding.failedAutoRotations(c.actor, c.scope ?? undefined);
    if (!rows.length && !failed.length) return [];
    const ids = [...new Set([...rows.map((r) => r.endpointId), ...failed.map((r) => r.endpointId)])];
    const [can, devs] = await Promise.all([this.editable(c.actor, ids), this.devices(this.acl.endpointVisibilityWhere(c.actor, c.scope), ids)]);
    // The Offboarding page is a Business Owner's or a Platform Admin's.
    const offboards = c.actor.isPlatformAdmin || (!c.actor.technician && this.acl.isBusinessOwner(c.actor));
    const out: QueueItem[] = [];
    for (const r of rows) {
      const e = devs.get(r.endpointId);
      if (!e || !can.has(e.id)) continue;
      const groupHref = offboards ? scopedHref('/offboarding', null, { businessId: r.businessId }) : undefined;
      out.push({
        key: `rotation:${e.id}`, kind: 'rotation_overdue', severity: 'warning',
        title: `${label(e)}: password rotation not acknowledged`,
        reason: `A new RustDesk password was staged ${age(r.stagedAt, c.now)} ago and the device has not confirmed it (${r.state === 'delivered' ? 'handed to the device' : 'not yet handed to the device'}). Until it does, its old password still works.`,
        business: e.customer, site: e.site, device: { id: e.id, name: label(e) }, affected: 1,
        since: r.stagedAt, evidence: evidenceOf(e.lastSeenAt, HEARTBEAT_STALE_MS, c.now), owner: UNASSIGNED,
        next: { label: 'Rotate again', href: `/endpoints/${e.id}` }, href: `/endpoints/${e.id}`,
        group: `rotation:${e.customer?.id ?? '-'}:${e.site?.id ?? '-'}`, groupHref: groupHref ?? `/endpoints/${e.id}`,
        groupNext: groupHref ? { label: 'Open pending rotations', href: groupHref } : null,
      });
    }
    for (const r of failed) {
      const e = devs.get(r.endpointId);
      if (!e || !can.has(e.id)) continue;
      out.push({
        key: `rotation-failed:${e.id}`, kind: 'rotation_overdue', severity: 'warning',
        title: `${label(e)}: automatic password rotation failed`,
        reason: `Its permanent RustDesk password was handed out ${age(r.disclosedAt, c.now)} ago. Rotate after use tried ${plural(r.attempts, 'time')} to stage a new one and has stopped trying, so the password that was handed out still works.`,
        business: e.customer, site: e.site, device: { id: e.id, name: label(e) }, affected: 1,
        since: r.lastAttemptAt ?? r.disclosedAt, evidence: evidenceOf(e.lastSeenAt, HEARTBEAT_STALE_MS, c.now), owner: UNASSIGNED,
        // Never grouped: a group's words are about staged rotations not yet acknowledged.
        next: { label: 'Rotate credential', href: `/endpoints/${e.id}` }, href: `/endpoints/${e.id}`,
      });
    }
    return out;
  }

  // ── Blocked pilot rings (§75, evaluateRingGate) ────────────────────────────

  async rings(c: CauseContext, deployments: (PatchDeployment & { customer: Ref })[]): Promise<QueueItem[]> {
    const manageable = deployments.filter((d) => c.actor.isPlatformAdmin || d.createdById === c.actor.userId
      || (!c.actor.technician && !c.actor.machine && c.actor.businessId === d.customerId && this.acl.isBusinessOwner(c.actor)));
    if (!manageable.length) return [];
    const blocked = await this.patching.blockedRings(manageable, c.now);
    const users = new Map((await this.prisma.user.findMany({ where: { id: { in: [...new Set(manageable.map((d) => d.createdById))] } }, select: { id: true, firstName: true, lastName: true, email: true } })).map((u) => [u.id, u]));
    const out: QueueItem[] = [];
    for (const d of manageable) {
      const b = blocked.get(d.id);
      if (!b) continue;
      const n = (d.rings as unknown as { endpointIds: string[] }[]).reduce((s, r) => s + r.endpointIds.length, 0);
      out.push({
        key: `ring:${d.id}`, kind: 'ring_blocked', severity: 'warning',
        title: b.ring < 0 ? `Patch deployment "${d.name}" paused` : `Patch deployment "${d.name}": ${b.ring === 0 ? 'pilot' : `ring ${b.ring}`} not passing`,
        reason: `${b.detail} The later rings (${plural(n, 'device')} in all) wait until this is dealt with.`,
        business: d.customer, site: null, device: null, affected: n,
        since: b.since.toISOString(), evidence: b.ring < 0 ? recordedAt(b.since, c.now) : evidenceOf(b.scannedAt, SCAN_STALE_MS, c.now), owner: person(users.get(d.createdById)),
        next: { label: b.ring < 0 ? 'Review and resume' : 'Open the deployment', href: `/patching/${d.id}` }, href: `/patching/${d.id}`,
      });
    }
    return out;
  }

  // ── Pending approvals, every queue (0.112's indicator) ─────────────────────

  async pendingApprovals(c: CauseContext): Promise<QueueItem[]> {
    const rows = await this.approvals.forQueue(c.actor, c.now);
    const WHAT: Record<PendingKind, string> = {
      actions: 'Approved action', patch_policies: 'Patch policy', schedules: 'Automation schedule',
      script_enable: 'Script to enable', script_review: 'Script version to review', technician_access: 'Technician access request',
      linux_packages: 'Linux update',
    };
    const out: QueueItem[] = [];
    for (const { kind, decidedOn, item, mayAct } of rows) {
      if (!mayAct) continue;
      if (c.scope && item.business?.id !== c.scope) continue;
      const signer = decidedOn === 'signer';
      const owner: Owner = signer ? { kind: 'role', name: 'Approvers on the approval signer' }
        : kind === 'script_review' ? { kind: 'role', name: 'Script reviewers' } : kind === 'linux_packages' ? { kind: 'role', name: 'Linux update approvers' } : { kind: 'role', name: 'Business Owner' };
      const next: NextAction = signer ? { label: 'Follow up or cancel', href: item.href } : { label: kind === 'script_review' ? 'Review' : 'Approve or deny', href: item.href };
      out.push({
        key: `approval:${kind}:${item.id}`, kind: 'approval_waiting', severity: 'info',
        title: `${WHAT[kind]}: ${item.title} awaiting approval`,
        reason: signer
          ? `Requested ${age(item.since, c.now)} ago${item.detail ? ` (${item.detail})` : ''}. It is approved on the approval signer by its roster; nothing runs until then.`
          : `Waiting ${age(item.since, c.now)} for a decision you can make here${item.detail ? ` (${item.detail})` : ''}.`,
        business: item.business ? { id: item.business.id, name: item.business.name ?? 'Unknown customer' } : null, site: null, device: null, affected: 0,
        since: item.since, evidence: recordedAt(item.since, c.now), owner, next, href: item.href,
      });
    }
    return out;
  }
}
