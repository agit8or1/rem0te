import { BadRequestException, ForbiddenException, Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { retentionConfig } from '../retention/retention-policy';
import { CONTROLS, effectiveStatus } from '../security-center/controls';
import { assessedPlatform } from '../security-center/posix-facts';
import { BANDS } from '../security-center/scores';
import { osSupport } from '../diagnostics-catalog/interpret';
import { ReportsService } from './reports.service';
import { availabilityOf, patchComplianceOf } from './period-history';
import {
  DAY_MS, PERIOD_SUMMARY_DEFINITION, daysOf, expectedFor, figure, keyOf, newest, notIncluded, parsePeriod, pct,
  type Figure, type FigureKey, type Period,
} from './period-summary';

const ID = /^[A-Za-z0-9_-]{1,64}$/;
/** The encryption controls, one per platform (win.bitlocker.os_volume, mac.filevault.enabled, linux.disk.root_encrypted). */
const ENCRYPTION = CONTROLS.filter((c) => c.category === 'encryption');
const ENCRYPTION_IDS = ENCRYPTION.map((c) => c.id);
const OPEN_ATTEMPT = new Set(['running', 'verifying']);
const iso = (d: Date) => d.toISOString();

/**
 * The period summary (0.284, §291, rep.period-summary; period-summary.ts has
 * the rules). One customer, a period of whole UTC days, every figure with its
 * source, newest evidence, completeness and unknowns. Data only.
 *
 * Scope is the reports': the customer through resolveScope (a customer the
 * caller cannot address is a 403 for a named one, a 404 for one that does
 * not exist), then only the computers the caller's endpointVisibilityWhere
 * lets them see in it: ACTIVE ones, and (0.305, rep.period-summary-retired)
 * ones archived on or after the period's first day, which count in the
 * history figures up to their retiredAt and in none of the figures "as they
 * stand now". Every history row is read by that customer AND those computers. A row written while a computer belonged
 * to another customer carries that customer and is never read here, so
 * customer A's history is never in B's summary, and a computer that moved is
 * not shown to the customer it left. Figures from data that needs more than
 * computers:view (alerts: monitoring:alerts; remote support: session
 * history; security scores and encryption: security:view) are left out with
 * the reason for a reader without it, never shown as zero.
 */
@Injectable()
export class PeriodSummaryService {
  private readonly alertRetentionDays = retentionConfig(process.env).alertDays;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly reports: ReportsService,
  ) {}

  /** The customer and the period, checked. */
  private async scope(actor: ActorContext, raw: Record<string, unknown>, now: number) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const asked = typeof raw.businessId === 'string' && raw.businessId.trim() ? raw.businessId.trim() : null;
    if (asked !== null && !ID.test(asked)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is not an id' });
    const customerId = this.acl.resolveScope(actor, asked) ?? asked;
    if (!customerId) throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'A period summary is one customer\'s: choose a customer.' });
    const business = await this.acl.assertBusinessInScope(actor, customerId);
    const p = parsePeriod({ from: raw.from, to: raw.to }, now);
    if ('error' in p) throw new BadRequestException({ code: 'INVALID_PERIOD', message: p.error });
    return { business: { id: business.id, name: business.name }, period: p };
  }

  async summary(actor: ActorContext, raw: Record<string, unknown>, at = new Date()) {
    const now = at.getTime();
    const { business, period } = await this.scope(actor, raw, now);
    // 0.305 (rep.period-summary-retired): the history figures also count a
    // computer archived on or after the period's first day, up to its
    // retirement; the figures "as they stand now" count only ACTIVE ones.
    // An ARCHIVED row with no retiredAt (none since 0226's backfill) cannot be
    // bounded and stays out.
    const all = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, business.id), { customerId: business.id }, {
        OR: [{ status: 'ACTIVE' }, { status: 'ARCHIVED', retiredAt: { gte: period.from }, createdAt: { lt: period.to } }],
      }] },
      select: {
        id: true, platform: true, status: true, createdAt: true, retiredAt: true, warrantyEndsAt: true, warrantyCheckedAt: true,
        inventory: { select: { osCaption: true, osBuild: true, collectedAt: true } },
      },
      orderBy: { id: 'asc' },
    });
    const eps = all.filter((e) => e.status === 'ACTIVE');
    const retired = all.filter((e) => e.status !== 'ACTIVE');
    const retiredAt = (e: (typeof all)[number]) => (e.status === 'ACTIVE' ? null : e.retiredAt);
    const ids = all.map((e) => e.id);
    const inPeriod = { gte: period.from, lt: period.to };
    const rowsWhere = { customerId: business.id, endpointId: { in: ids }, day: inPeriod };

    // Expected observation: each computer from its enrolment (or the period start) to now (or the period end).
    const expected = all.map((e) => expectedFor(period, e.createdAt, now, retiredAt(e)));
    const expectedMinutes = expected.reduce((a, x) => a + x.minutes, 0);
    const expectedDays = expected.reduce((a, x) => a + x.days, 0);

    const [avTotals, avByDay, patchByDay, patchNewest, scoreRows] = ids.length ? await Promise.all([
      this.prisma.endpointAvailabilityDaily.aggregate({ where: rowsWhere, _sum: { onlineMinutes: true, agentSilentMinutes: true, offlineMinutes: true, coverageMinutes: true }, _max: { lastObservedAt: true }, _count: { _all: true } }),
      this.prisma.endpointAvailabilityDaily.groupBy({ by: ['day'], where: rowsWhere, _sum: { onlineMinutes: true, agentSilentMinutes: true, offlineMinutes: true, coverageMinutes: true }, _count: { _all: true } }),
      this.prisma.endpointPatchDaily.groupBy({ by: ['day', 'state'], where: rowsWhere, _count: { _all: true } }),
      this.prisma.endpointPatchDaily.aggregate({ where: rowsWhere, _max: { computedAt: true } }),
      // Each computer's newest score row in the period.
      this.prisma.endpointScoreDaily.findMany({
        where: rowsWhere, distinct: ['endpointId'], orderBy: [{ endpointId: 'asc' }, { day: 'desc' }],
        select: { endpointId: true, postureBand: true, healthBand: true, computedAt: true },
      }),
    ]) : [null, [], [], null, []];

    const figures = {} as Record<FigureKey, Figure>;

    // ── Device counts (now) ────────────────────────────────────────────────
    const plat = { windows: 0, macos: 0, linux: 0, other: 0 };
    for (const e of eps) { const a = assessedPlatform(e.platform); if (a) plat[a]++; else plat.other++; }
    figures.device_counts = figure('endpoints', at, 100, eps.filter((e) => !e.platform).length, {
      active: eps.length, ...plat, enrolled_in_period: eps.filter((e) => e.createdAt >= period.from && e.createdAt < period.to).length,
      retired_in_period: retired.filter((e) => e.retiredAt && e.retiredAt < period.to).length,
      retired_since_period: retired.filter((e) => e.retiredAt && e.retiredAt >= period.to).length,
    }, 'Active computers now, by platform. A computer archived on or after the period\'s first day is counted in the period\'s history figures up to when it was archived (retired_in_period, retired_since_period), and not in the figures as they stand now.');

    // ── Availability (history) ─────────────────────────────────────────────
    const s = avTotals?._sum;
    const av = availabilityOf(s ? [{ onlineMinutes: s.onlineMinutes ?? 0, agentSilentMinutes: s.agentSilentMinutes ?? 0, offlineMinutes: s.offlineMinutes ?? 0, coverageMinutes: s.coverageMinutes ?? 0 }] : [], expectedMinutes);
    figures.availability_minutes = figure('staleness_sweep', avTotals?._max.lastObservedAt ?? null, av.completenessPercent, av.unobserved, {
      online: av.online, agent_silent: av.agentSilent, offline: av.offline, observed: av.observed, unobserved: av.unobserved, expected: av.expected,
      online_percent_of_observed: av.onlinePercentOfObserved,
    }, 'Minutes observed by the staleness sweep, once a minute. Unobserved minutes are unknown, never online; the percentage is of observed minutes only.');

    // ── Patch compliance (history) ─────────────────────────────────────────
    const pc = patchComplianceOf(patchByDay.map((g) => ({ state: g.state, n: g._count._all })), expectedDays);
    figures.patch_compliance = figure('patch_history', patchNewest?._max.computedAt ?? null, pc.completenessPercent, pc.unknown + pc.missing, {
      compliant: pc.compliant, not_compliant: pc.notCompliant, unknown: pc.unknown, unobserved: pc.missing, device_days: pc.deviceDays,
      compliance_percent_of_known: pc.compliancePercentOfKnown,
    }, 'Device-days. A day with no stored row, a stale scan or no scan is unknown, never compliant; the percentage is of days whose state is known.');

    // ── Score bands (history: each computer's newest row in the period) ────
    const bands = (pick: (r: (typeof scoreRows)[number]) => string | null) => {
      const v: Record<string, number> = Object.fromEntries(BANDS.map((b) => [b, 0]));
      let unknown = all.length - scoreRows.length;
      for (const r of scoreRows) { const b = pick(r); if (b && b in v) v[b]++; else unknown++; }
      return { v, unknown };
    };
    const scoreNewest = newest(scoreRows.map((r) => r.computedAt));
    if (this.acl.can(actor, CAP.SECURITY_VIEW)) {
      const b = bands((r) => r.postureBand);
      figures.security_score_bands = figure('security_scores', scoreNewest, pct(all.length - b.unknown, all.length), b.unknown, { ...b.v, not_enough_evidence: b.unknown }, 'Each computer\'s newest daily Security Posture band in the period. No row, or not enough evidence, is unknown.');
    } else figures.security_score_bands = notIncluded('security_scores', 'Needs the Security & Compliance Center permission (security:view).');
    {
      const b = bands((r) => r.healthBand);
      figures.health_score_bands = figure('security_scores', scoreNewest, pct(all.length - b.unknown, all.length), b.unknown, { ...b.v, not_enough_evidence: b.unknown }, 'Each computer\'s newest daily Endpoint Health band in the period, without reader-gated inputs. No row is unknown.');
    }

    // ── Encryption (now) ───────────────────────────────────────────────────
    if (this.acl.can(actor, CAP.SECURITY_VIEW)) {
      const findings = eps.length ? await this.prisma.endpointSecurityFinding.findMany({ where: { endpointId: { in: eps.map((e) => e.id) }, controlId: { in: ENCRYPTION_IDS } }, select: { endpointId: true, controlId: true, status: true, checkedAt: true } }) : [];
      const byEp = new Map<string, typeof findings>();
      for (const f of findings) byEp.set(f.endpointId, [...(byEp.get(f.endpointId) ?? []), f]);
      const t = { encrypted: 0, not_encrypted: 0, unknown: 0, not_assessed: 0 };
      for (const e of eps) {
        const p = assessedPlatform(e.platform);
        const c = ENCRYPTION.find((x) => x.platform === p);
        if (!c) { t.not_assessed++; continue; }
        const f = byEp.get(e.id)?.find((x) => x.controlId === c.id);
        const st = f ? effectiveStatus(c, f.status, f.checkedAt, now) : 'unknown';
        if (st === 'pass') t.encrypted++; else if (st === 'fail') t.not_encrypted++; else t.unknown++;
      }
      const assessed = eps.length - t.not_assessed;
      figures.encryption_coverage = figure('security_findings', newest(findings.map((f) => f.checkedAt)), pct(t.encrypted + t.not_encrypted, assessed), t.unknown + t.not_assessed, {
        ...t, coverage_percent_of_known: t.encrypted + t.not_encrypted ? Math.round((t.encrypted / (t.encrypted + t.not_encrypted)) * 1000) / 10 : null,
      }, 'The system volume\'s encryption check as it stands now. No current evidence is unknown, never encrypted.');
    } else figures.encryption_coverage = notIncluded('security_findings', 'Needs the Security & Compliance Center permission (security:view).');

    // ── Warranty and end of support (now) ──────────────────────────────────
    const w = { expired: 0, ends_within_90_days: 0, active: 0, unknown: 0 };
    for (const e of eps) {
      if (!e.warrantyEndsAt) w.unknown++;
      else if (e.warrantyEndsAt.getTime() < now) w.expired++;
      else if (e.warrantyEndsAt.getTime() < now + 90 * DAY_MS) w.ends_within_90_days++;
      else w.active++;
    }
    figures.warranty = figure('warranty', newest(eps.map((e) => e.warrantyCheckedAt)), pct(eps.length - w.unknown, eps.length), w.unknown, w, 'End dates as stored now, entered by hand or read from the vendor. No date is unknown.');
    const os = { ended: 0, ending_soon: 0, supported: 0, unknown: 0, not_assessed: 0 };
    for (const e of eps) {
      if (assessedPlatform(e.platform) !== 'windows') { os.not_assessed++; continue; }
      const st = osSupport(e.inventory?.osCaption, e.inventory?.osBuild, e.inventory?.collectedAt ? iso(e.inventory.collectedAt) : null, now).state;
      if (st === 'critical') os.ended++; else if (st === 'warning') os.ending_soon++; else if (st === 'healthy') os.supported++; else os.unknown++;
    }
    const winCount = eps.length - os.not_assessed;
    figures.end_of_support = figure('os_servicing', newest(eps.map((e) => e.inventory?.collectedAt)), pct(winCount - os.unknown, winCount), os.unknown + os.not_assessed, os, 'Windows builds against the end-of-servicing table, as inventoried now. macOS and Linux are not assessed.');

    // ── Alerts by kind (history, monitoring:alerts) ────────────────────────
    let alertsWhere: Prisma.MonitorAlertWhereInput | null = null;
    try { alertsWhere = this.reports.periodAlertsWhere(actor, business.id); } catch (e) { if (!(e instanceof ForbiddenException)) throw e; }
    if (alertsWhere) {
      const where = { AND: [alertsWhere, { customerId: business.id, firstSeenAt: inPeriod }] };
      const [byKind, recurring, last] = await Promise.all([
        this.prisma.monitorAlert.groupBy({ by: ['kind'], where, _count: { _all: true } }),
        this.prisma.monitorAlert.groupBy({ by: ['endpointId', 'kind'], where: { AND: [where, { endpointId: { not: null } }] }, _count: { _all: true }, having: { id: { _count: { gt: 1 } } } }),
        this.prisma.monitorAlert.aggregate({ where, _max: { lastSeenAt: true } }),
      ]);
      const v: Record<string, number> = {};
      for (const g of byKind) v[keyOf(g.kind)] = (v[keyOf(g.kind)] ?? 0) + g._count._all;
      for (const g of recurring) { const k = `recurring_devices:${keyOf(g.kind)}`.slice(0, 64); v[k] = (v[k] ?? 0) + 1; }
      v.total = byKind.reduce((a, g) => a + g._count._all, 0);
      // Resolved alerts older than the alert retention are pruned: the part of the period before it is not complete.
      const kept = Math.max(period.from.getTime(), now - this.alertRetentionDays * DAY_MS);
      const covered = Math.max(0, Math.min(period.to.getTime(), now) - kept), span = Math.max(1, Math.min(period.to.getTime(), now) - period.from.getTime());
      figures.alerts_by_kind = figure('monitor_alerts', last._max.lastSeenAt, pct(covered, span), 0, v, `Alerts raised in the period, by monitor kind; recurring_devices counts the computers with two or more of one kind. Resolved alerts are kept ${this.alertRetentionDays} days.`);
    } else figures.alerts_by_kind = notIncluded('monitor_alerts', 'Needs the monitoring:alerts permission.');

    // ── Remote support (history, session history) ──────────────────────────
    if (this.acl.can(actor, CAP.HISTORY_VIEW) || this.acl.isBusinessOwner(actor)) {
      const where: Prisma.SupportSessionWhereInput = { customerId: business.id, endpointId: { in: ids }, createdAt: inPeriod };
      // With no computers, `in: []` matches nothing: the three reads return empty.
      const [byStatus, measured, last] = await Promise.all([
        this.prisma.supportSession.groupBy({ by: ['status'], where, _count: { _all: true } }),
        this.prisma.supportSession.aggregate({ where: { ...where, duration: { not: null } }, _sum: { duration: true }, _count: { _all: true } }),
        this.prisma.supportSession.aggregate({ where, _max: { createdAt: true } }),
      ]);
      const n = (st: string) => byStatus.find((g) => g.status === st)?._count._all ?? 0;
      const sessions = byStatus.reduce((a, g) => a + g._count._all, 0);
      const completed = n('SESSION_COMPLETED');
      const unmeasured = Math.max(0, completed - (measured._count._all ?? 0));
      figures.remote_support = figure('support_sessions', last._max.createdAt ?? null, pct(completed - unmeasured, completed), unmeasured + n('STATUS_UNKNOWN'), {
        sessions, completed, failed: n('FAILED'), canceled: n('CANCELED'), status_unknown: n('STATUS_UNKNOWN'),
        measured_minutes: Math.round((measured._sum.duration ?? 0) / 60), unmeasured_sessions: unmeasured,
      }, 'Remote sessions started in the period on these computers. Minutes are measured connection only; a session whose start or end was not observed has none.');
    } else figures.remote_support = notIncluded('support_sessions', 'Needs the session history permission.');

    // ── Remediation outcomes (history) ─────────────────────────────────────
    {
      const where = { customerId: business.id, endpointId: { in: ids }, createdAt: inPeriod };
      const [byState, last] = ids.length ? await Promise.all([
        this.prisma.autoRemediationAttempt.groupBy({ by: ['state'], where, _count: { _all: true } }),
        this.prisma.autoRemediationAttempt.aggregate({ where, _max: { updatedAt: true } }),
      ]) : [[], null];
      const v: Record<string, number> = {};
      let open = 0, total = 0;
      for (const g of byState) { v[keyOf(g.state)] = g._count._all; total += g._count._all; if (OPEN_ATTEMPT.has(g.state)) open += g._count._all; }
      v.total = total;
      figures.remediation_outcomes = figure('auto_remediation', last?._max.updatedAt ?? null, pct(total - open, total), open, v, 'Automatic remediation attempts started in the period, by how each ended (cleared: the monitor saw the alert clear). Running or verifying is unknown yet.');
    }

    // ── Monitoring coverage (now, and observation in the period) ───────────
    {
      const cov = await this.reports.periodOfflineCoverage(actor, business.id);
      const observed = ids.length ? (await this.prisma.endpointAvailabilityDaily.groupBy({ by: ['endpointId'], where: rowsWhere })).length : 0;
      figures.monitoring_coverage = figure('monitor_rules', at, 100, 0, {
        devices: cov.computers, offline_monitored: cov.computers - cov.not.length, offline_not_monitored: cov.not.length,
        observed_by_sweep_in_period: observed, never_observed_in_period: Math.max(0, all.length - observed),
      }, 'Which computers an enabled Offline monitor applies to now, and how many the staleness sweep observed at least once in the period.');
    }

    // ── Per day ────────────────────────────────────────────────────────────
    const key = (d: Date) => d.toISOString().slice(0, 10);
    const avDay = new Map(avByDay.map((g) => [key(g.day), g]));
    const pDay = new Map<string, Record<string, number>>();
    for (const g of patchByDay) { const k = key(g.day); pDay.set(k, { ...(pDay.get(k) ?? {}), [g.state]: g._count._all }); }
    const series = daysOf(period).map((d) => {
      const one: Period = { from: new Date(`${d}T00:00:00Z`), to: new Date(Date.parse(`${d}T00:00:00Z`) + DAY_MS), days: 1 };
      const exp = all.map((e) => expectedFor(one, e.createdAt, now, retiredAt(e)));
      const a = avDay.get(d)?._sum, p = pDay.get(d) ?? {};
      const known = (p.compliant ?? 0) + (p.not_compliant ?? 0) + (p.unknown ?? 0);
      const expDevices = exp.filter((x) => x.days).length;
      return {
        day: d,
        availability: { online: a?.onlineMinutes ?? 0, agent_silent: a?.agentSilentMinutes ?? 0, offline: a?.offlineMinutes ?? 0, observed: a?.coverageMinutes ?? 0, expected: Math.max(exp.reduce((s2, x) => s2 + x.minutes, 0), a?.coverageMinutes ?? 0) },
        patch: { compliant: p.compliant ?? 0, not_compliant: p.not_compliant ?? 0, unknown: p.unknown ?? 0, unobserved: Math.max(0, expDevices - known) },
      };
    });

    return {
      report: 'period-summary' as const,
      generatedAt: iso(at),
      definition: PERIOD_SUMMARY_DEFINITION,
      business,
      from: iso(period.from).slice(0, 10), to: new Date(period.to.getTime() - DAY_MS).toISOString().slice(0, 10), days: period.days,
      devices: eps.length,
      retiredDevices: retired.length,
      figures,
      series,
    };
  }

  /**
   * The same summary as a JSON file: what a person downloads and what a
   * schedule attaches. Audited (REPORT_EXPORTED, logOrFail) before it
   * leaves, as every report export is.
   */
  async exportJson(actor: ActorContext, raw: Record<string, unknown>, via?: { scheduleId: string; recipients: number }) {
    const data = await this.summary(actor, raw);
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: data.business.id,
      resource: 'report', resourceId: 'period-summary',
      meta: {
        report: 'period-summary', rows: data.devices, format: 'json',
        filters: { businessId: data.business.id, from: data.from, to: data.to },
        viaTechnicianAssignment: !!actor.technician,
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = data.generatedAt.slice(0, 16).replace(/[:T]/g, '-');
    return { filename: `period-summary-${data.from}-${data.to}-${stamp}.json`, body: JSON.stringify(data, null, 2), contentType: 'application/json; charset=utf-8', rows: data.devices };
  }
}
