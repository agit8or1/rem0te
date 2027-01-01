import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma, type MonitorAlert, type MonitorRule } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { postAlertWebhook } from '../common/alert-webhook';
import {
  agentMonitorConfig, dedupKeyOf, type Destination, isEmailDestination, dueLevels, effectiveRules, EMPTY_STATE, evaluateEvents, evaluateLive, evaluateService, evaluateWarranty,
  NotifyLevel, OUTAGE, outageDecision, outageKeyOf, sanitizeReport, scopesFor, SEVERITY_RANK, suppressionFor,
  drivePrefixOf, evaluateDrives, evaluateFailedUpdates, evaluateMissingUpdates, evaluateUptime, type SeenUpdates,
  ASSET_ID, assetKeyOf, BACKUP_KINDS, evaluateBackup,
  SECURITY_KINDS, evaluatePolicyDrift, driftGroupingOf,
  ROTATION_KINDS, evaluateRotation,
  FORECAST_KINDS, evaluateForecast, DRIVE_LETTER,
  SUPPORT_KINDS, evaluateWindowsSupport,
  type Live, type MonitorStateLike, type RuleLike, type Severity, type Verdict,
} from './engine';
import { AlertTicketsService } from './alert-tickets.service';
import { supersededCuts, volumeOf } from './volume-keys';
import { volumeWord } from './forecast-alerts';
import { revocationAlertReason, ROTATION_REFUSAL_REASONS, unrotatableAlertReason, type RevocationAlertReason, type RotationRefusalReason, type UnrotatableAlertReason } from './rotation-alerts';
import { AlertEventsService } from './alert-events.service';
import { EmailService } from '../email/email.service';
import { alertMail } from '../email/mail-content';
import { PublicUrlService } from '../platform/public-url.service';
import { GroupMembershipService } from '../group-policy/membership.service';
import { classifyEvents, classifyThreshold, worse, type Classification } from './classify';
import { QualityEngineService } from './quality-engine.service';
import { netmonGrouping } from './outage-dependencies';
import { DRIFT_GROUP_KIND, POLICY_ID, driftGroupAlert, driftGroupDecision, driftGroupKeyOf, driftKeyOf } from './drift-alerts';
import { cleanBuild } from '../security-center/vuln-msrc';
import { msrcFeedState, qualityFixesFor } from '../patching/quality-fixes';
import { AlertEvidence, evidence, evidenceOf, observationOrder, recovery, recoveryFrom, type AlertRecovery } from './evidence';

/**
 * Monitoring (v0.29): the evaluator, the sweep and the notifier.
 *
 *   heartbeat      → onLiveSample: disk, processor and memory monitors
 *   monitor-report → ingestReport: service and event monitors
 *   sweep (60 s)   → offline, agent-silent and restart-pending monitors, event-alert
 *                    clearing, orphan clean-up, site outage correlation,
 *                    then notification and escalation
 *
 * Monitoring is read-side. It changes nothing on a computer, it keeps running
 * during a containment pause (that is when you most want it), and a
 * maintenance window — MonitorSuppression — only silences who is TOLD: the
 * alert is still raised and shown. Neither a window nor anything else here
 * touches ContainmentPause or SecurityAlert.
 *
 * Two sweepers (two API instances) are safe: alert creation loses on the
 * partial unique index, and every notification is claimed with a
 * compare-and-set on `escalationLevel` before it is sent. MONITOR_SWEEP=off
 * turns the sweep off in a process anyway.
 */

/** 0.142 (sec.policy-drift-grouping): one monitor, customer and policy's computers this pass. */
type DriftBucket = { rule: { id: string; key: string; severity: string }; tenantId: string | null; customerId: string; policyId: string; threshold: number | null; breaching: string[]; holding: string[] };
type Ep = { id: string; tenantId: string | null; customerId: string | null; siteId: string | null; name: string; platform?: string | null; osVersion?: string | null };
type Policy = { scopeKey: string; levels: NotifyLevel[]; ticketing: { enabled: boolean; minSeverity: Severity } };

/** 0.281 (§288): the detail as stored: its `evidence` is kept only when it is AlertEvidence. */
function checkedEvidence(detail: Record<string, unknown>): Record<string, unknown> {
  if (!('evidence' in detail) || AlertEvidence.safeParse(detail.evidence).success) return detail;
  const rest = { ...detail };
  delete rest.evidence;
  return rest;
}

const LIVE_KINDS = new Set(['DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH']);
/** 0.36: AGENT_SILENT — reachable through RustDesk, agent not checking in (opt-in). */
const SWEEP_KINDS = new Set(['OFFLINE', 'REBOOT_PENDING', 'AGENT_SILENT']);
/** What the agent is asked about and reports on: the heartbeat's monitor block and the monitor report. */
const AGENT_KINDS: ReadonlySet<string> = new Set(['SERVICE_STOPPED', 'EVENT_MATCH']);
/** Both of the above: what one heartbeat's monitoring step resolves, once (0.195). */
const HEARTBEAT_KINDS: ReadonlySet<string> = new Set([...LIVE_KINDS, ...AGENT_KINDS]);
/**
 * 0.55: read from what the server already stores — the inventory pass's
 * drives, the live sample's boot time, the patch scan and update-install
 * results — by the sweep, at most every MONITOR_INVENTORY_SECONDS (default
 * five minutes: the evidence moves on a six-hourly or daily cadence).
 */
const INVENTORY_KINDS: ReadonlySet<string> = new Set(['DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED']);
const inventoryEveryMs = () => { const s = Number(process.env.MONITOR_INVENTORY_SECONDS); return Number.isFinite(s) && s >= 1 ? s * 1000 : 5 * 60_000; };
/** How far back update-install results are read for UPDATE_FAILED (its longest window). */
const DEPLOYMENT_LOOKBACK_MS = 90 * 86_400_000;
/**
 * 0.239 (mon.disk-forecast, §235): the disk forecast is re-drawn at most this
 * often (default an hour; the volume samples it reads arrive six-hourly).
 * MONITOR_FORECAST_SECONDS overrides it, for tests.
 */
const forecastEveryMs = () => { const s = Number(process.env.MONITOR_FORECAST_SECONDS); return Number.isFinite(s) && s >= 1 ? s * 1000 : 60 * 60_000; };
/** The longest window a forecast monitor may name (FORECAST.windows), so one read serves every monitor. */
const FORECAST_READ_DAYS = 30;
const RECHECK_MS = 60 * 60_000;
/** The offline correlation hold. MONITOR_OFFLINE_HOLD_SECONDS overrides it, for tests. */
const offlineHoldMs = () => { const s = Number(process.env.MONITOR_OFFLINE_HOLD_SECONDS); return Number.isFinite(s) && s >= 1 ? s * 1000 : OUTAGE.holdMs; };

@Injectable()
export class MonitoringService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Monitoring');
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;
  private inventoryAt = 0;
  private forecastAt = 0;

  constructor(
    private readonly prisma: PrismaService,
    private readonly events: AlertEventsService,
    private readonly email: EmailService,
    private readonly urls: PublicUrlService,
    private readonly groups: GroupMembershipService,
    private readonly tickets: AlertTicketsService,
    private readonly quality: QualityEngineService,
  ) {}

  onModuleInit() {
    // 0.281 (§288, cs.alert-events-durable-emit): alert events owed to ClientSt0r are retried as a step of this
    // sweep, the one monitoring timer; AlertEventsService has none of its own.
    this.addSweepStep('alert-event-retry', (now) => this.events.retryOwed(now));
    if (process.env.MONITOR_SWEEP === 'off') return;
    const every = Math.max(2, Number(process.env.MONITOR_SWEEP_SECONDS) || 60) * 1000;
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(30_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  // ── Rules ─────────────────────────────────────────────────────────────────

  private asRule(r: MonitorRule): RuleLike & MonitorRule { return r as unknown as RuleLike & MonitorRule; }

  /**
   * The effective monitors for one computer — optionally only those of
   * `kinds`, which is what each heartbeat-time caller needs.
   *
   * 0.35: device-group monitors apply by the groups the computer is in NOW
   * (group-policy/membership.service.ts), and membership is evaluated only
   * for groups that can change the answer: those carrying a monitor whose
   * key has a monitor of a wanted kind at some scope. That is exact, not a
   * shortcut — a key with no monitor of a wanted kind anywhere cannot yield
   * one, whichever scope wins it — and it keeps the heartbeat from
   * evaluating fifty rule groups to find that it has no service monitors.
   */
  async rulesFor(ep: { id: string; customerId: string | null; siteId: string | null }, kinds?: ReadonlySet<string>) {
    return (await this.resolveFor(ep, kinds)).rules;
  }

  /** rulesFor, plus the scope keys that applied (the device page lists them). */
  async resolveFor(ep: { id: string; customerId: string | null; siteId: string | null }, kinds?: ReadonlySet<string>) {
    const fixed = scopesFor(ep);
    const rows = (await this.prisma.monitorRule.findMany({
      where: { OR: [{ scopeKey: { in: fixed } }, ...(ep.customerId ? [{ customerId: ep.customerId, groupId: { not: null } }] : [])] },
    })).map((r) => this.asRule(r));
    const wantedKeys = kinds ? new Set(rows.filter((r) => kinds.has(r.kind)).map((r) => r.key)) : null;
    const groupIds = [...new Set(rows.filter((r) => r.groupId && (!wantedKeys || wantedKeys.has(r.key))).map((r) => r.groupId!))];
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const scopes = scopesFor(ep, membership?.groupsOf(ep.id) ?? []);
    const eff = effectiveRules(rows, scopes);
    return { rules: kinds ? eff.filter((r) => kinds.has(r.kind)) : eff, scopes };
  }

  private async endpoint(endpointId: string): Promise<Ep | null> {
    return this.prisma.endpoint.findFirst({ where: { id: endpointId, status: 'ACTIVE' }, select: { id: true, tenantId: true, customerId: true, siteId: true, name: true, platform: true, osVersion: true } });
  }

  /** The `monitor` block of an authenticated heartbeat response, or null when nothing is asked. */
  async heartbeatConfig(endpointId: string) {
    const ep = await this.endpoint(endpointId);
    if (!ep) return null;
    return this.agentConfigFor(endpointId, await this.rulesFor(ep, AGENT_KINDS));
  }

  /**
   * One heartbeat's monitoring step (0.195, audit phase 5): onLiveSample
   * then heartbeatConfig, with the computer and its monitors read once
   * instead of twice. Resolving both kind sets together is exact, for the
   * reason rulesFor gives: a group is evaluated when it carries a key that
   * has a wanted kind somewhere, so a key with a live monitor brings in the
   * same groups either way, and the extra groups an agent-kind key brings in
   * cannot change who wins a live-kind key. Live alerts are applied before
   * the agent block is built, as before; neither changes a monitor.
   */
  async heartbeatStep(endpointId: string, now = new Date()) {
    const ep = await this.endpoint(endpointId);
    if (!ep) return null;
    const rules = await this.rulesFor(ep, HEARTBEAT_KINDS);
    await this.applyLiveRules(ep, rules.filter((r) => LIVE_KINDS.has(r.kind)), now);
    return this.agentConfigFor(endpointId, rules.filter((r) => AGENT_KINDS.has(r.kind)));
  }

  private async agentConfigFor(endpointId: string, rules: Awaited<ReturnType<MonitoringService['rulesFor']>>) {
    const evKeys = rules.filter((r) => r.kind === 'EVENT_MATCH').map((r) => r.key);
    const states = evKeys.length ? await this.prisma.endpointMonitorState.findMany({ where: { endpointId, ruleKey: { in: evKeys } }, select: { ruleKey: true, checkedAt: true } }) : [];
    return agentMonitorConfig(rules, Object.fromEntries(states.map((s) => [s.ruleKey, s.checkedAt])));
  }

  // ── Evidence in ───────────────────────────────────────────────────────────

  /** A monitor report from an authenticated agent: service states and event-rule counts. */
  async ingestReport(endpointId: string, raw: unknown, now = new Date()) {
    const ep = await this.endpoint(endpointId);
    if (!ep) return { accepted: false, reason: 'unknown_endpoint' };
    const rules = await this.rulesFor(ep, AGENT_KINDS);
    const cfg = agentMonitorConfig(rules, {});
    // 0.321 (§337): the keys of monitors on the Security log, whose samples are redacted.
    const report = sanitizeReport(raw, { services: cfg?.services ?? [], eventKeys: (cfg?.events ?? []).map((e) => e.key), securityKeys: (cfg?.events ?? []).filter((e) => e.log === 'Security').map((e) => e.key) });
    await this.prisma.endpointInventory.upsert({
      where: { endpointId },
      create: { endpointId, monitorReport: report as unknown as Prisma.InputJsonValue, monitorReportedAt: now },
      update: { monitorReport: report as unknown as Prisma.InputJsonValue, monitorReportedAt: now },
    });
    const states = await this.states(endpointId, rules.map((r) => r.key));
    for (const r of rules) {
      if (r.kind === 'SERVICE_STOPPED') {
        const name = String((r.params as { service?: string }).service ?? '');
        const svc = report.services.find((s) => s.name.toLowerCase() === name.toLowerCase());
        await this.apply(ep, r, evaluateService(r, svc, ep.name, states.get(r.key) ?? EMPTY_STATE, now), now, { repeat: true });
      } else if (r.kind === 'EVENT_MATCH') {
        const ev = report.events.find((e) => e.key === r.key);
        if (!ev) continue;
        // 0.66: classify before anything is raised (classify.ts). Events that
        // match a known-harmless pattern are taken out of the count the
        // threshold sees, and recorded, never dropped.
        const view = { severity: r.severity, params: r.params as Record<string, unknown> };
        const first = ev.count > 0 ? classifyEvents(view, { count: ev.count, samples: ev.samples }) : null;
        if (first) await this.recordFingerprints(ep, r.key, String((r.params as { log?: unknown }).log ?? ''), ev.samples, first, now);
        // 0.67: approved alert quality rules, before the threshold and before
        // anything is raised, notified or ticketed. The classifier makes the
        // one decision again with each rule's verdict; pending rules are only
        // counted (quality-engine.service.ts).
        const q = first ? await this.quality.forEvents(ep, { key: r.key, id: r.id }, first, now) : null;
        const cls = first && q ? classifyEvents(view, { count: ev.count, samples: ev.samples }, q.adjust) : first;
        const v = evaluateEvents(r, ev, ep.name, states.get(r.key) ?? EMPTY_STATE, now, cls ? cls.effectiveCount : 0);
        // 0.281 (§288): a report older than the last one never moves the agent's next query ("since") back.
        const prevAt = states.get(r.key)?.checkedAt ?? null;
        const checkedAt = prevAt && Date.parse(ev.checkedAt) < Date.parse(prevAt) ? undefined : ev.checkedAt;
        const alertId = await this.apply(ep, r, v, now, { repeat: true, checkedAt, cls });
        if (alertId && cls) {
          const fps = cls.samples.filter((d) => d.class !== 'BENIGN').map((d) => d.fingerprint);
          if (fps.length) await this.prisma.monitorEventFingerprint.updateMany({ where: { endpointId: ep.id, ruleKey: r.key, fingerprint: { in: fps } }, data: { lastAlertId: alertId } });
        }
      }
    }
    return { accepted: true, services: report.services.length, events: report.events.length };
  }

  /** After a heartbeat wrote a live sample: the resource monitors. */
  async onLiveSample(endpointId: string, now = new Date()) {
    const ep = await this.endpoint(endpointId);
    if (!ep) return;
    await this.applyLiveRules(ep, await this.rulesFor(ep, LIVE_KINDS), now);
  }

  private async applyLiveRules(ep: Ep, rules: Awaited<ReturnType<MonitoringService['rulesFor']>>, now: Date) {
    const endpointId = ep.id;
    if (!rules.length) return;
    const live = await this.live(endpointId, ep.name);
    if (!live) return;
    const states = await this.states(endpointId, rules.map((r) => r.key));
    for (const r of rules) await this.apply(ep, r, evaluateLive(r, live, states.get(r.key) ?? EMPTY_STATE, now, true), now, { repeat: true });
  }

  private async live(endpointId: string, name: string): Promise<Live | null> {
    const e = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { isOnline: true, lastSeenAt: true, inventory: { select: { cpuLoadPercent: true, memoryTotalMb: true, memoryFreeMb: true, systemDiskTotalMb: true, systemDiskFreeMb: true, liveSampledAt: true, rebootRequired: true, updatesCheckedAt: true } } },
    });
    if (!e) return null;
    const i = e.inventory;
    return {
      name, isOnline: e.isOnline, lastSeenAt: e.lastSeenAt,
      cpuLoadPercent: i?.cpuLoadPercent ?? null, memoryTotalMb: i?.memoryTotalMb ?? null, memoryFreeMb: i?.memoryFreeMb ?? null,
      systemDiskTotalMb: i?.systemDiskTotalMb ?? null, systemDiskFreeMb: i?.systemDiskFreeMb ?? null, liveSampledAt: i?.liveSampledAt ?? null,
      rebootRequired: i?.rebootRequired ?? null, updatesCheckedAt: i?.updatesCheckedAt ?? null,
    };
  }

  private async states(endpointId: string, keys: string[]) {
    const rows = keys.length ? await this.prisma.endpointMonitorState.findMany({ where: { endpointId, ruleKey: { in: keys } } }) : [];
    return new Map(rows.map((r) => [r.ruleKey, r as MonitorStateLike & { checkedAt: string | null }]));
  }

  private async saveState(endpointId: string, ruleKey: string, s: MonitorStateLike, checkedAt?: string) {
    const data = { breachCount: s.breachCount, okCount: s.okCount, breachSince: s.breachSince, lastMatchAt: s.lastMatchAt, ...(checkedAt ? { checkedAt } : {}) };
    await this.prisma.endpointMonitorState.upsert({ where: { endpointId_ruleKey: { endpointId, ruleKey } }, create: { endpointId, ruleKey, ...data }, update: data });
  }

  private async apply(ep: Ep, rule: RuleLike & { id: string }, v: Verdict, now: Date, o: { repeat: boolean; checkedAt?: string; saveState?: boolean; cls?: Classification | null }): Promise<string | null> {
    if (v.verdict === 'skip') return null;
    if (o.saveState !== false) await this.saveState(ep.id, rule.key, v.state, o.checkedAt);
    if (v.verdict === 'breach') return this.raise(ep, rule, v.title, v.detail, now, o.repeat, undefined, o.cls ?? null);
    else if (v.verdict === 'ok' && v.clear) await this.resolveOpen(dedupKeyOf(rule.key, ep.id), null, 'Cleared: the monitor reads normal again.', now, recoveryFrom(v.evidence, now));
    return null;
  }

  /**
   * 0.66: every event the agent sent, one row per computer, monitor and
   * fingerprint — harmless ones included — with the newest raw event. At most
   * SAMPLES_MAX upserts per report with matches; nothing when there were none.
   */
  private async recordFingerprints(ep: Ep, ruleKey: string, log: string, samples: { eventId: number | null; level: number | null; provider: string | null; message: string | null; at?: string | null }[], cls: Classification, now: Date) {
    const done = new Set<string>();
    for (let i = 0; i < cls.samples.length; i++) {
      const d = cls.samples[i];
      if (done.has(d.fingerprint)) continue;
      done.add(d.fingerprint);
      const raw = samples[i] ?? {};
      const small = (n: number | null) => (typeof n === 'number' && n >= 0 && n <= 2_147_483_647 ? n : null);
      const data = {
        class: d.class, basis: d.basis, matched: d.matched, classifierVersion: cls.v, sample: raw as Prisma.InputJsonValue, lastSeenAt: now,
        customerId: ep.customerId, tenantId: ep.tenantId,
      };
      try {
        await this.prisma.monitorEventFingerprint.upsert({
          where: { endpointId_ruleKey_fingerprint: { endpointId: ep.id, ruleKey, fingerprint: d.fingerprint } },
          create: { endpointId: ep.id, ruleKey, fingerprint: d.fingerprint, log, provider: d.provider?.slice(0, 128) ?? null, eventId: small(d.eventId), level: small(d.level), statusCode: d.statusCode, component: d.component, firstSeenAt: now, ...data },
          update: { ...data, seen: { increment: 1 } },
        });
      } catch (e) {
        // Two reports at once can both try the create; the second is a repeat.
        if ((e as { code?: string }).code !== 'P2002') throw e;
      }
    }
  }

  // ── Alert lifecycle ───────────────────────────────────────────────────────

  /** `dedupKey` is the rule and computer, or (0.55, DRIVE_FREE) the rule, computer and drive. */
  async raise(ep: Ep, rule: RuleLike & { id: string }, title: string, detail: Record<string, unknown>, now: Date, repeat: boolean, dedupKey = dedupKeyOf(rule.key, ep.id), cls: Classification | null = null) {
    // 0.66: an event monitor's severity is the classifier's (never above the
    // monitor's); a threshold monitor's is the monitor's own.
    let decided = cls ?? classifyThreshold(rule.severity);
    // 0.67: a threshold monitor's alert under an approved alert quality rule:
    // suppressed (nothing raised, notified or ticketed) or capped. (A site
    // outage is not raised here, and no rule names one.)
    if (!cls) {
      const t = await this.quality.forThreshold(ep, { key: rule.key, id: rule.id }, rule.severity as Severity, now);
      if (t.severity === null) return null;
      if (t.ruleId && t.severity !== rule.severity) decided = { ...classifyThreshold(t.severity), basis: 'quality_rule', ruleSeverity: rule.severity as Severity, qualityRules: [t.ruleId], reasons: [`rule_capped:${t.ruleId}`] };
    }
    const severity = (decided.severity ?? rule.severity) as Severity;
    // 0.281 (§288): the evidence the monitor wrote is stored only as AlertEvidence; anything else is dropped, never stored half-formed.
    detail = checkedEvidence(detail);
    const bump = async (a: MonitorAlert) => {
      // 0.281 (§288): an observation older than what the alert holds (its lastSeenAt, or its evidence's observed_at)
      // changes nothing. The compare-and-set on lastSeenAt keeps a newer write made in between.
      if (observationOrder(a, { at: now, detail }) === 'older') return;
      // An open event alert keeps the worst it has seen, and the decision
      // that made it so; a threshold alert follows its monitor.
      const keep = cls && SEVERITY_RANK[a.severity as Severity] > SEVERITY_RANK[severity];
      await this.prisma.monitorAlert.updateMany({
        where: { id: a.id, lastSeenAt: { lte: now } },
        data: {
          lastSeenAt: now, title: title.slice(0, 300), detail: detail as Prisma.InputJsonValue, ruleId: rule.id, ...(repeat ? { occurrences: { increment: 1 } } : {}),
          ...(keep ? {} : { severity: cls ? worse(a.severity as Severity, severity) : severity, classification: decided as unknown as Prisma.InputJsonValue, classifierVersion: decided.v, fingerprint: decided.fingerprint }),
        },
      });
    };
    const open = await this.prisma.monitorAlert.findFirst({ where: { dedupKey, state: { not: 'RESOLVED' } } });
    if (open) { await bump(open); return open.id; }
    // 0.142 (sec.policy-drift-grouping): a grouping drift monitor's new alert waits its window, so computers that drift together are told about once.
    const grouping = rule.kind === 'SECURITY_POLICY_DRIFT' ? driftGroupingOf(rule) : { on: false as const };
    const notifyFrom = rule.kind === 'OFFLINE' ? new Date(now.getTime() + offlineHoldMs()) : grouping.on ? new Date(now.getTime() + grouping.holdMs) : now;
    try {
      const a = await this.prisma.monitorAlert.create({
        data: {
          tenantId: ep.tenantId, customerId: ep.customerId, siteId: ep.siteId, endpointId: ep.id, ruleId: rule.id, ruleKey: rule.key, kind: rule.kind,
          dedupKey, severity, title: title.slice(0, 300), detail: detail as Prisma.InputJsonValue,
          classification: decided as unknown as Prisma.InputJsonValue, classifierVersion: decided.v, fingerprint: decided.fingerprint,
          firstSeenAt: now, lastSeenAt: now, notifyFrom, nextCheckAt: notifyFrom,
          events: { create: { type: 'raised', detail: { rule: rule.key, inheritedFrom: (rule as { inheritedFrom?: string }).inheritedFrom ?? null, class: decided.class, basis: decided.basis, ...(decided.matched ? { matched: decided.matched } : {}) } } },
        },
      });
      return a.id;
    } catch (e) {
      if ((e as { code?: string }).code !== 'P2002') throw e;
      const again = await this.prisma.monitorAlert.findFirst({ where: { dedupKey, state: { not: 'RESOLVED' } } });
      if (again) await bump(again);
      return again?.id ?? null;
    }
  }

  /** Resolve the open alert with this key, if any. `actorId` null = the monitor itself. */
  async resolveOpen(dedupKey: string, actorId: string | null, note: string, now = new Date(), rec?: AlertRecovery) {
    const a = await this.prisma.monitorAlert.findFirst({ where: { dedupKey, state: { not: 'RESOLVED' } } });
    if (!a) return null;
    return this.resolve(a, actorId, note, now, rec);
  }

  /**
   * 0.281 (§288): the resolve and its recovery observation are one statement:
   * `detail.recovery` is merged into the stored detail (every other key kept)
   * only by the call that resolves it. A person's resolve records `by:
   * person` and no reading; the monitor's, the reading that cleared it when
   * there was one (`rec`), else that the condition is gone.
   */
  async resolve(a: MonitorAlert, actorId: string | null, note: string, now = new Date(), rec?: AlertRecovery) {
    const rc: AlertRecovery = actorId ? recovery({ by: 'person', now }) : rec ?? recovery({ by: 'monitor', now, basis: 'condition_gone' });
    // 0.292 (§298): the resolve, its timeline row and the alert.resolved event it owes are one transaction.
    const r = await this.prisma.$transaction(async (tx) => {
      const n = await tx.$executeRaw`UPDATE "MonitorAlert" SET "state" = 'RESOLVED'::"AlertState", "resolvedAt" = ${now}, "resolvedById" = ${actorId}, "resolveNote" = ${note.slice(0, 300)},
        "detail" = (CASE WHEN jsonb_typeof("detail") = 'object' THEN "detail" ELSE '{}'::jsonb END) || jsonb_build_object('recovery', ${JSON.stringify(rc)}::jsonb)
        WHERE "id" = ${a.id} AND "state" <> 'RESOLVED'::"AlertState"`;
      if (!n) return 0;
      await tx.monitorAlertEvent.create({ data: { alertId: a.id, type: 'resolved', actorId, detail: { note: note.slice(0, 300) } } });
      await this.events.owe(tx, a.id, 'alert.resolved');
      return n;
    });
    if (!r) return null;
    if (a.kind === 'SITE_OUTAGE' || a.kind === DRIFT_GROUP_KIND) {
      // Its computers are no longer grouped: any still offline (0.142: or still drifting) are told about on their own from now.
      await this.prisma.monitorAlert.updateMany({ where: { parentId: a.id, state: 'OPEN' }, data: { notifyFrom: now, nextCheckAt: now } });
    }
    if (a.kind === 'NETWORK_MONITOR') {
      // 0.286 (§293): a network monitor's alert is an outage parent too (outage-dependencies.ts). Its dependents still
      // offline are told about on their own from now, as a site outage's are; each keeps its own row, evidence, timeline
      // and its link to the parent it was grouped under.
      await this.prisma.monitorAlert.updateMany({ where: { parentId: a.id, state: 'OPEN' }, data: { notifyFrom: now, nextCheckAt: now } });
    }
    if (a.lastNotifiedAt) {
      const policy = await this.policyFor(a.customerId);
      const reached = (policy?.levels ?? []).slice(0, a.escalationLevel);
      const fresh = await this.prisma.monitorAlert.findUnique({ where: { id: a.id }, include: VIEW_INCLUDE });
      if (fresh) {
        const results = await this.deliverAll(reached.flatMap((l) => l.destinations), 'alert.resolved', fresh, null, policy!.scopeKey);
        await this.prisma.monitorAlertEvent.create({ data: { alertId: a.id, type: 'notified', detail: { level: null, kind: 'resolved', results } as Prisma.InputJsonValue } });
      }
    }
    await this.events.flush(a.id);
    return a.id;
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  /**
   * 0.67: extra steps run first in every sweep (alert quality rules' expiry
   * and review reminders). Registered by their own service, so the sweep stays
   * the one timer: MONITOR_SWEEP=off stops them with it.
   */
  private readonly steps: { name: string; run: (now: Date) => Promise<unknown> }[] = [];
  addSweepStep(name: string, run: (now: Date) => Promise<unknown>) { this.steps.push({ name, run }); }

  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      for (const s of this.steps) {
        try { await s.run(now); } catch (e) { this.logger.error(`monitoring sweep step ${s.name}: ${(e as Error).message}`); }
      }
      await this.evaluateSweepRules(now);
      await this.correlateOutages(now);
      await this.notifyPass(now);
      // 0.55: automatic PSA tickets, after notification so an alert's hold
      // and maintenance window have been looked at this tick. Only here:
      // MONITOR_SWEEP=off stops it with the rest of the sweep.
      await this.tickets.pass(now);
    } catch (e) {
      this.logger.error(`monitoring sweep: ${(e as Error).stack ?? e}`);
    } finally { this.busy = false; }
  }

  private async evaluateSweepRules(now: Date) {
    const rules = (await this.prisma.monitorRule.findMany()).map((r) => this.asRule(r));
    const eps = await this.prisma.endpoint.findMany({
      where: { status: 'ACTIVE' },
      select: { id: true, tenantId: true, customerId: true, siteId: true, name: true, isOnline: true, lastSeenAt: true, warrantyEndsAt: true, inventory: { select: { rebootRequired: true, updatesCheckedAt: true } } },
    });
    const valid = new Set<string>();
    // 0.270 (§273): a network monitor's alert has no computer and no monitor rule; NetworkMonitorsService raises and closes it.
    const openRows = await this.prisma.monitorAlert.findMany({ where: { state: { not: 'RESOLVED' }, kind: { notIn: ['SITE_OUTAGE', DRIFT_GROUP_KIND, 'NETWORK_MONITOR'] } }, select: { id: true, dedupKey: true, kind: true, endpointId: true, title: true, detail: true } });
    const open = new Map(openRows.map((a) => [a.dedupKey, a]));
    const sweepKeys = [...new Set(rules.filter((r) => SWEEP_KINDS.has(r.kind) || r.kind === 'EVENT_MATCH').map((r) => r.key))];
    const stateRows = sweepKeys.length ? await this.prisma.endpointMonitorState.findMany({ where: { ruleKey: { in: sweepKeys } } }) : [];
    const states = new Map(stateRows.map((s) => [`${s.endpointId}|${s.ruleKey}`, s as MonitorStateLike]));
    // 0.55: a drive monitor's alerts are one per drive; while the rule applies, any of them is valid.
    const validPrefixes = new Set<string>();
    const inventoryWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // 0.81: the backup kinds, per computer, over the backup assets linked to it.
    const backupWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // 0.133: the security kind, per computer, over its security policies' drift history.
    const securityWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // 0.211: the rotation kind, per computer, over its own permanent password's rotation.
    const rotationWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // 0.239: the disk forecast kind, per computer, over its stored volume history.
    const forecastWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // 0.326 (§352): the Windows support kind, per computer, from its inventory and the stored guide months.
    const supportWork: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[] = [];
    // Group membership, once for this tick and never kept past it: the
    // groups that carry a monitor, each evaluated over its whole business.
    const membership = await this.groups.snapshot(rules.filter((r) => r.groupId).map((r) => r.groupId!));
    for (const ep of eps) {
      const eff = effectiveRules(rules, scopesFor(ep, membership.groupsOf(ep.id)));
      const inv = eff.filter((r) => INVENTORY_KINDS.has(r.kind));
      if (inv.length) inventoryWork.push({ ep, rules: inv });
      const bk = eff.filter((r) => BACKUP_KINDS.has(r.kind));
      if (bk.length) backupWork.push({ ep, rules: bk });
      const sk = eff.filter((r) => SECURITY_KINDS.has(r.kind));
      if (sk.length) securityWork.push({ ep, rules: sk });
      const rk = eff.filter((r) => ROTATION_KINDS.has(r.kind));
      if (rk.length) rotationWork.push({ ep, rules: rk });
      const fk = eff.filter((r) => FORECAST_KINDS.has(r.kind));
      if (fk.length) forecastWork.push({ ep, rules: fk });
      const wk = eff.filter((r) => SUPPORT_KINDS.has(r.kind));
      if (wk.length) supportWork.push({ ep, rules: wk });
      for (const r of eff) {
        const dk = dedupKeyOf(r.key, ep.id);
        valid.add(dk);
        // 0.81: likewise a backup monitor's alerts, one per asset.
        // 0.133: and a security monitor's, one per policy.
        if (r.kind === 'DRIVE_FREE' || BACKUP_KINDS.has(r.kind) || SECURITY_KINDS.has(r.kind)) validPrefixes.add(drivePrefixOf(r.key, ep.id));
        // 0.239: and a forecast monitor's, one per drive.
        if (FORECAST_KINDS.has(r.kind)) validPrefixes.add(drivePrefixOf(r.key, ep.id));
        const st = states.get(`${ep.id}|${r.key}`) ?? EMPTY_STATE;
        if (SWEEP_KINDS.has(r.kind)) {
          const live: Live = {
            name: ep.name, isOnline: ep.isOnline, lastSeenAt: ep.lastSeenAt, cpuLoadPercent: null, memoryTotalMb: null, memoryFreeMb: null,
            systemDiskTotalMb: null, systemDiskFreeMb: null, liveSampledAt: null,
            rebootRequired: ep.inventory?.rebootRequired ?? null, updatesCheckedAt: ep.inventory?.updatesCheckedAt ?? null,
          };
          const v = evaluateLive(r, live, st, now, false);
          if (v.verdict === 'skip') continue;
          // Write state only when it moved, or a fleet costs a write per computer per minute.
          const moved = (v.state.breachSince?.getTime() ?? null) !== (st.breachSince?.getTime() ?? null);
          const isOpen = open.has(dk);
          // An open agent-silent alert's title says how long ("silent for 3 d");
          // it is rewritten when that coarse figure changes, not every tick.
          const stale = v.verdict === 'breach' && r.kind === 'AGENT_SILENT' && open.get(dk)?.title !== v.title.slice(0, 300);
          if (v.verdict === 'breach' && isOpen && !moved && !stale) continue;
          if (v.verdict !== 'breach' && !isOpen && !moved) continue;
          await this.apply(ep, r, v, now, { repeat: false, saveState: moved || v.verdict === 'breach' });
        } else if (r.kind === 'WARRANTY_EXPIRING') {
          // 0.56: stateless, from the stored end date. A date that moved
          // closes the open alert and raises one naming the new date.
          const v = evaluateWarranty(r, ep.warrantyEndsAt, ep.name, st, now);
          const was = open.get(dk);
          if (v.verdict === 'breach') {
            const wasEnds = (was?.detail as { endsAt?: unknown } | null)?.endsAt;
            if (was && wasEnds !== v.detail.endsAt) await this.resolveOpen(dk, null, 'Cleared: the warranty end date changed.', now);
            else if (was && was.title === v.title.slice(0, 300)) continue;
            await this.apply(ep, r, v, now, { repeat: false, saveState: false });
          } else if (v.verdict === 'ok' && was) {
            await this.resolveOpen(dk, null, 'Cleared: the warranty end date is no longer within the warning period.', now, recoveryFrom(v.evidence, now));
          }
        } else if (r.kind === 'EVENT_MATCH' && open.has(dk)) {
          const v = evaluateEvents(r, undefined, ep.name, st, now);
          // 0.281 (§288): the reading that clears it is none matching for the quiet period.
          if (v.verdict === 'ok' && v.clear) await this.resolveOpen(dk, null, 'Cleared: no matching events for the quiet period.', now, recovery({ by: 'monitor', now, value: 0, basis: 'reading' }));
        }
      }
    }
    const inventoryDue = now.getTime() - this.inventoryAt >= inventoryEveryMs();
    // 0.142: an open drift group is looked at on the same cadence even with no security work left, so a group whose monitor is gone closes.
    if (inventoryDue && (inventoryWork.length || backupWork.length || securityWork.length || rotationWork.length || supportWork.length || await this.prisma.monitorAlert.count({ where: { kind: DRIFT_GROUP_KIND, state: { not: 'RESOLVED' } } }))) {
      this.inventoryAt = now.getTime();
      if (inventoryWork.length) await this.evaluateInventoryRules(inventoryWork, open, now);
      if (backupWork.length) await this.evaluateBackupRules(backupWork, open, now);
      if (rotationWork.length) await this.evaluateRotationRules(rotationWork, open, now);
      if (supportWork.length) await this.evaluateSupportRules(supportWork, open, now);
      const buckets = securityWork.length ? await this.evaluatePolicyDriftRules(securityWork, open, now) : new Map<string, DriftBucket>();
      await this.groupPolicyDrift(buckets, now);
    }
    // 0.239: the disk forecast, on its own slower cadence.
    if (forecastWork.length && now.getTime() - this.forecastAt >= forecastEveryMs()) {
      this.forecastAt = now.getTime();
      await this.evaluateForecastRules(forecastWork, open, now);
    }
    // An open alert whose monitor no longer applies (removed, disabled, moved scope) or whose computer was retired.
    for (const [dk, a] of open) {
      if (!valid.has(dk) && !validPrefixes.has(dk.slice(0, dk.lastIndexOf(':') + 1))) await this.resolveOpen(dk, null, 'Closed: the monitor no longer applies to this computer, or the computer was retired.', now);
      void a;
    }
  }

  /**
   * 0.326 (§352, pm.os-support-fleet-warning, pm.quality-update-staleness):
   * WINDOWS_SUPPORT on the inventory cadence, from the stored inventory and
   * the msrc feed's stored months (engine.ts evaluateWindowsSupport). One
   * alert per computer. An open alert is left alone while its cause and title
   * are the same, so nothing is notified twice; a changed cause (ending →
   * ended, behind → ended) resolves it and raises the new one, which is
   * notified once. Unknown clears.
   */
  private async evaluateSupportRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string; detail?: unknown }>, now: Date) {
    const ids = work.map((w) => w.ep.id);
    const facts = new Map<string, { platform: string | null; agentVersion: string | null; osCaption: string | null; osBuild: string | null; osRevision: number | null; inventoryAt: number | null }>();
    for (let i = 0; i < ids.length; i += 500) {
      const rows = await this.prisma.endpoint.findMany({
        where: { id: { in: ids.slice(i, i + 500) } },
        select: { id: true, platform: true, agentVersion: true, inventory: { select: { osCaption: true, osBuild: true, osRevision: true, collectedAt: true } } },
      });
      for (const r of rows) facts.set(r.id, { platform: r.platform, agentVersion: r.agentVersion, osCaption: r.inventory?.osCaption ?? null, osBuild: r.inventory?.osBuild ?? null, osRevision: r.inventory?.osRevision ?? null, inventoryAt: r.inventory?.collectedAt?.getTime() ?? null });
    }
    const feed = await msrcFeedState(this.prisma, now.getTime());
    const fixes = await qualityFixesFor(this.prisma, [...facts.values()].map((f) => cleanBuild(f.osBuild)).filter((b): b is string => !!b), feed);
    for (const { ep, rules } of work) {
      const f = facts.get(ep.id);
      if (!f) continue;
      const build = cleanBuild(f.osBuild);
      for (const r of rules) {
        try {
          const dk = dedupKeyOf(r.key, ep.id);
          const v = evaluateWindowsSupport(r, f, ep.name, build ? fixes.get(build) ?? [] : [], feed, EMPTY_STATE, now);
          const was = open.get(dk);
          if (v.verdict === 'breach') {
            const wasCause = (was?.detail as { cause?: unknown } | null | undefined)?.cause;
            if (was && wasCause !== v.detail.cause) await this.resolveOpen(dk, null, `Cleared: the cause changed (${String(wasCause ?? 'unknown')} → ${String(v.detail.cause)}); a new alert says so.`, now);
            else if (was && was.title === v.title.slice(0, 300)) continue;
            await this.raise(ep, r, v.title, v.detail, now, false, dk);
          } else if (v.verdict === 'ok' && was) {
            await this.resolveOpen(dk, null, 'Cleared: this Windows build is supported and no stored monthly update is missing, or the state can no longer be judged from the inventory.', now, recoveryFrom(v.evidence, now));
          }
        } catch (e) {
          this.logger.warn(`windows support monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
  }

  /**
   * 0.81: BACKUP_STALE, BACKUP_FAILED, DRILL_FAILED and RPO_EXCEEDED, from the
   * backup rows a provider reported (backups/) — stored data only, read here
   * and written nowhere. One alert per asset linked to the computer
   * (assetKeyOf); an asset no longer linked (or gone) closes its alert. A
   * verdict raises (or rewrites a changed title, without counting a repeat),
   * clears, or — skip, hold — leaves things as they are.
   */
  private async evaluateBackupRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string }>, now: Date) {
    const ids = work.map((w) => w.ep.id);
    type Asset = Prisma.BackupProtectedAssetGetPayload<{ include: { objective: true; jobs: true; recoveryPoints: true; drills: true } }>;
    const byEp = new Map<string, Asset[]>();
    const bizIds = new Set<string>();
    for (let i = 0; i < ids.length; i += 200) {
      const rows = await this.prisma.backupProtectedAsset.findMany({
        where: { endpointId: { in: ids.slice(i, i + 200) } },
        include: {
          objective: true,
          jobs: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 20 },
          recoveryPoints: { orderBy: [{ pointAt: 'desc' }, { id: 'asc' }], take: 1 },
          drills: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 20 },
        },
        orderBy: { id: 'asc' }, take: 5000,
      });
      for (const r of rows) {
        if (!r.endpointId || !ASSET_ID.test(r.id)) continue;
        const l = byEp.get(r.endpointId) ?? []; l.push(r); byEp.set(r.endpointId, l);
        bizIds.add(r.customerId);
      }
    }
    const bizObj = new Map((bizIds.size ? await this.prisma.backupObjective.findMany({ where: { customerId: { in: [...bizIds] }, assetId: null } }) : []).map((o) => [o.customerId, o]));
    for (const { ep, rules } of work) {
      // An asset of another business can never be linked here (0097's trigger); checked again anyway.
      const assets = (byEp.get(ep.id) ?? []).filter((x) => x.customerId === ep.customerId);
      for (const r of rules) {
        try {
          const prefix = drivePrefixOf(r.key, ep.id);
          const seen = new Set<string>();
          for (const x of assets) {
            const dk = assetKeyOf(r.key, ep.id, x.id);
            seen.add(dk);
            const v = evaluateBackup(r, `${ep.name} · ${x.name}`, {
              firstSeenAt: x.firstSeenAt, jobs: x.jobs, points: x.recoveryPoints, drills: x.drills,
              objective: x.objective ? { rpoMinutes: x.objective.rpoMinutes, rtoMinutes: x.objective.rtoMinutes } : null,
              businessObjective: bizObj.get(x.customerId) ?? null,
            }, now);
            const cur = open.get(dk);
            if (v.verdict === 'breach') {
              if (!cur || cur.title !== v.title.slice(0, 300)) await this.raise(ep, r, v.title, { ...v.detail, assetId: x.id, asset: x.name }, now, false, dk);
            } else if (v.verdict === 'ok' && cur) {
              await this.resolveOpen(dk, null, 'Cleared: the backup provider\'s latest report no longer shows the problem.', now, recoveryFrom(v.evidence, now));
            }
          }
          for (const dk of open.keys()) if (dk.startsWith(prefix) && !seen.has(dk)) await this.resolveOpen(dk, null, 'Closed: that backup asset is no longer linked to this computer.', now);
        } catch (e) {
          this.logger.warn(`backup monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
  }

  /**
   * 0.211 (sec.rotation-overdue-notify, §206): CREDENTIAL_ROTATION, from the
   * rotation columns of each computer's RustdeskNode and its rotate-after-use
   * job — read here with findMany and written nowhere. Only the computers
   * with something to say are read: a rotation pending, a job given up, or an
   * alert of this kind open (so it can clear). rotation-alerts.ts decides. A
   * breach raises, or rewrites a changed title; a hold rewrites an open alert
   * and never raises; a clear resolves with a note that names an
   * acknowledgement only when the device made one. The select names no
   * password, ciphertext, secret or RustDesk ID: none can reach an alert.
   *
   * 0.218 (sec.rotation-notify-refusals, §213): two more facts, each read
   * only for computers in this pass. The newest revocation whose rotation of
   * a computer could not be staged, from the open offboarding cases' rotation
   * rows (startedAt and the reason only; the staging error's text is never
   * read past revocationAlertReason), and, for a computer with a rotation
   * pending, the server's newest refusal of its confirmation since that
   * staging (ENDPOINT_CREDENTIAL_ROTATION_FAILED, its time and reason word).
   */
  private async evaluateRotationRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string; detail?: unknown }>, now: Date) {
    const ids = work.map((w) => w.ep.id);
    const keys = new Set(work.flatMap((w) => w.rules.map((r) => dedupKeyOf(r.key, w.ep.id))));
    const openEps = new Set([...open.keys()].filter((k) => keys.has(k)).map((k) => k.slice(k.indexOf(':') + 1)));
    type Node = { endpointId: string | null; pendingPasswordAt: Date | null; rotationDeliveredAt: Date | null; rotationAckAt: Date | null; passwordDisclosedAt: Date | null; afterUseJob: { state: string; disclosedAt: Date; attempts: number; lastAttemptAt: Date | null } | null };
    const idSet = new Set(ids);
    // 0.218: revocation rotations not staged. A case with such a row never
    // completes (offboarding.service.ts get), so only open ones are read,
    // newest first and bounded.
    // 0.222 (§217): and, from the same rows, the newest unattested revocation
    // the server can never stage (Linux, macOS, Managed Secure Access).
    const unrotatable = new Map<string, { at: number; reason: UnrotatableAlertReason; disclosedAt: number | null }>();
    const revocation = await this.revocationsNotStaged(idSet, unrotatable);
    const byEp = new Map<string, Node>();
    for (let i = 0; i < ids.length; i += 200) {
      const chunk = ids.slice(i, i + 200);
      const rows: Node[] = await this.prisma.rustdeskNode.findMany({
        where: { endpointId: { in: chunk }, OR: [{ pendingPasswordAt: { not: null } }, { afterUseJob: { state: 'failed' } }, { endpointId: { in: chunk.filter((id) => openEps.has(id) || revocation.has(id) || unrotatable.has(id)) } }] },
        select: {
          endpointId: true, pendingPasswordAt: true, rotationDeliveredAt: true, rotationAckAt: true, passwordDisclosedAt: true,
          afterUseJob: { select: { state: true, disclosedAt: true, attempts: true, lastAttemptAt: true } },
        },
        take: 1000,
      });
      for (const r of rows) if (r.endpointId) byEp.set(r.endpointId, r);
    }
    // 0.218: the server's refusals of a pending rotation's confirmation.
    const refusal = new Map<string, { at: number; reason: RotationRefusalReason }>();
    const pendingAt = new Map([...byEp].filter(([, n]) => n.pendingPasswordAt).map(([id, n]) => [id, n.pendingPasswordAt!.getTime()]));
    if (pendingAt.size) {
      const since = new Date(Math.min(...pendingAt.values()));
      const refused = await this.prisma.activityLog.findMany({
        where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED', resourceId: { in: [...pendingAt.keys()] }, createdAt: { gte: since } },
        select: { resourceId: true, createdAt: true, metadata: true }, orderBy: { createdAt: 'desc' }, take: 5000,
      });
      for (const f of refused) {
        if (!f.resourceId || refusal.has(f.resourceId) || f.createdAt.getTime() < pendingAt.get(f.resourceId)!) continue;
        const word = (f.metadata as { reason?: unknown } | null)?.reason;
        refusal.set(f.resourceId, { at: f.createdAt.getTime(), reason: (ROTATION_REFUSAL_REASONS as readonly unknown[]).includes(word) ? word as RotationRefusalReason : 'digest_mismatch' });
      }
    }
    // 0.222 (§217): for a Managed Secure Access computer, its row's state and
    // the agent's report of replacing the permanent password; for an open
    // unrotatable alert, the newest attestation that the password was changed
    // on the device (who and when, for the resolve note). Read only.
    const msaIds = [...unrotatable].filter(([, u]) => u.reason === 'msa_managed').map(([id]) => id);
    const msa = new Map<string, { state: string; securedAt: number | null }>();
    if (msaIds.length) {
      for (const m of await this.prisma.msaManagedComputer.findMany({ where: { endpointId: { in: msaIds } }, select: { endpointId: true, state: true, legacySecuredAt: true } })) {
        msa.set(m.endpointId, { state: m.state, securedAt: m.legacySecuredAt ? m.legacySecuredAt.getTime() : null });
      }
    }
    const attestFor = [...open].filter(([k, a]) => keys.has(k) && (a.detail as { cause?: unknown } | null | undefined)?.cause === 'unrotatable').map(([k]) => k.slice(k.indexOf(':') + 1));
    const attested = new Map<string, { at: number; by: string }>();
    if (attestFor.length) {
      const rows = await this.prisma.activityLog.findMany({
        where: { action: 'ENDPOINT_PASSWORD_CHANGE_ATTESTED', resourceId: { in: attestFor } },
        select: { resourceId: true, createdAt: true, metadata: true }, orderBy: { createdAt: 'desc' }, take: 1000,
      });
      for (const a of rows) {
        if (!a.resourceId || attested.has(a.resourceId)) continue;
        const by = (a.metadata as { attestedBy?: unknown } | null)?.attestedBy;
        attested.set(a.resourceId, { at: a.createdAt.getTime(), by: typeof by === 'string' && by ? by : 'a person' });
      }
    }
    const t = (d: Date | null | undefined) => (d ? d.getTime() : null);
    for (const { ep, rules } of work) {
      const n = byEp.get(ep.id) ?? null;
      for (const r of rules) {
        try {
          const dk = dedupKeyOf(r.key, ep.id);
          const cur = open.get(dk);
          const v = evaluateRotation(r, {
            name: ep.name, pendingAt: t(n?.pendingPasswordAt), deliveredAt: t(n?.rotationDeliveredAt), ackAt: t(n?.rotationAckAt), disclosedAt: t(n?.passwordDisclosedAt),
            job: n?.afterUseJob ? { state: n.afterUseJob.state, disclosedAt: n.afterUseJob.disclosedAt.getTime(), attempts: n.afterUseJob.attempts, lastAttemptAt: t(n.afterUseJob.lastAttemptAt) } : null,
            refusal: refusal.get(ep.id) ?? null, revocation: revocation.get(ep.id) ?? null,
            unrotatable: unrotatable.has(ep.id) ? { ...unrotatable.get(ep.id)!, msa: msa.get(ep.id) ?? null } : null,
            attestation: (cur as { detail?: { cause?: unknown } } | undefined)?.detail?.cause === 'unrotatable' ? attested.get(ep.id) ?? null : null,
            open: !!cur, now: now.getTime(),
          });
          if (v.verdict === 'breach') {
            if (!cur || cur.title !== v.title.slice(0, 300)) await this.raise(ep, r, v.title, v.detail, now, false, dk);
          } else if (v.verdict === 'hold') {
            // Only an alert already open is touched: a rotation is staged again, not yet acknowledged. Nothing is raised.
            if (cur && cur.title !== v.openTitle.slice(0, 300)) await this.raise(ep, r, v.openTitle, v.openDetail, now, false, dk);
          } else if (v.verdict === 'ok' && cur) {
            await this.resolveOpen(dk, null, v.note, now, recoveryFrom(v.evidence, now));
          }
        } catch (e) {
          this.logger.warn(`rotation monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
  }

  /**
   * 0.218 (§213): for each of these computers, the newest revocation (its
   * offboarding case's start) whose rotation of it could not be staged, with
   * the reason as revocationAlertReason words it. Read only; nothing but the
   * case's start and its rotation rows' ids and reason fields is used.
   */
  private async revocationsNotStaged(ids: Set<string>, unrotatable?: Map<string, { at: number; reason: UnrotatableAlertReason; disclosedAt: number | null }>) {
    const out = new Map<string, { at: number; reason: RevocationAlertReason }>();
    const cases = await this.prisma.offboardingCase.findMany({ where: { completedAt: null }, select: { startedAt: true, steps: true }, orderBy: { startedAt: 'desc' }, take: 2000 });
    for (const c of cases) {
      const rows = (c.steps as { rotations?: { endpointId?: unknown; stagedAt?: unknown; error?: unknown; notStaged?: unknown; attestedAt?: unknown; disclosedAt?: unknown }[] } | null)?.rotations;
      if (!Array.isArray(rows)) continue;
      for (const row of rows) {
        if (typeof row?.endpointId !== 'string' || !ids.has(row.endpointId)) continue;
        // 0.222 (§217): the newest unattested row the server can never stage.
        const u = unrotatable && !unrotatable.has(row.endpointId) ? unrotatableAlertReason(row) : null;
        if (u) {
          const d = typeof row.disclosedAt === 'string' ? Date.parse(row.disclosedAt) : NaN;
          unrotatable!.set(row.endpointId, { at: c.startedAt.getTime(), reason: u, disclosedAt: Number.isFinite(d) ? d : null });
        }
        if (out.has(row.endpointId)) continue;
        const reason = revocationAlertReason(row);
        if (reason) out.set(row.endpointId, { at: c.startedAt.getTime(), reason });
      }
    }
    return out;
  }

  /**
   * 0.133 (sec.policy-drift-alerts, §125): SECURITY_POLICY_DRIFT, from the
   * drift history the score sweep stores (SecurityPolicyDrift) — read here
   * with findMany and written nowhere. For each computer, the newest row of
   * each policy's history and the score sweep's last visit (the newest daily
   * score row) go to drift-alerts.ts, which decides. One alert per computer
   * and policy (driftKeyOf); a policy whose history is gone (deleted with its
   * policy, or the computer moved business) closes its alert. A breach
   * raises, or rewrites a changed title; a clear resolves; a hold rewrites an
   * open alert so it says what is known now, and never raises or clears;
   * pending waits out the grace period.
   */
  private async evaluatePolicyDriftRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string }>, now: Date): Promise<Map<string, DriftBucket>> {
    // 0.142 (sec.policy-drift-grouping): each computer's alert is decided exactly as in 0.133; the buckets only count them for groupPolicyDrift.
    const buckets = new Map<string, DriftBucket>();
    const ids = work.map((w) => w.ep.id);
    type Row = { endpointId: string; customerId: string; policyId: string; toState: string; revision: number; at: Date };
    const byEp = new Map<string, Row[]>();
    const visited = new Map<string, Date>();
    for (let i = 0; i < ids.length; i += 200) {
      const chunk = ids.slice(i, i + 200);
      const rows = await this.prisma.securityPolicyDrift.findMany({
        where: { endpointId: { in: chunk } },
        orderBy: [{ endpointId: 'asc' }, { policyId: 'asc' }, { at: 'desc' }], distinct: ['endpointId', 'policyId'],
        select: { endpointId: true, customerId: true, policyId: true, toState: true, revision: true, at: true },
        take: 10_000,
      });
      for (const r of rows) { const l = byEp.get(r.endpointId) ?? []; l.push(r); byEp.set(r.endpointId, l); }
      const last = await this.prisma.endpointScoreDaily.groupBy({ by: ['endpointId'], where: { endpointId: { in: chunk } }, _max: { computedAt: true } });
      for (const v of last) if (v._max.computedAt) visited.set(v.endpointId, v._max.computedAt);
    }
    for (const { ep, rules } of work) {
      // A drift row of another business can never be on this computer (0119's triggers); checked again anyway.
      const rows = (byEp.get(ep.id) ?? []).filter((x) => x.customerId === ep.customerId && POLICY_ID.test(x.policyId));
      for (const r of rules) {
        try {
          const prefix = drivePrefixOf(r.key, ep.id);
          const seen = new Set<string>();
          const grouping = driftGroupingOf(r);
          for (const x of rows) {
            const dk = driftKeyOf(r.key, ep.id, x.policyId);
            seen.add(dk);
            const v = evaluatePolicyDrift(r, { name: ep.name, policyId: x.policyId, state: x.toState, since: x.at, revision: x.revision, visitedAt: visited.get(ep.id) ?? null }, now);
            const cur = open.get(dk);
            let alertId: string | null = cur?.id ?? null;
            if (v.verdict === 'breach') {
              if (!cur || cur.title !== v.title.slice(0, 300)) alertId = await this.raise(ep, r, v.title, v.detail, now, false, dk);
            } else if (v.verdict === 'ok') {
              if (cur) await this.resolveOpen(dk, null, v.note, now, recoveryFrom(v.evidence, now));
            } else if (v.verdict === 'hold' && cur && cur.title !== v.openTitle.slice(0, 300)) {
              // Only an alert already open is touched: it now says the state is unknown or not re-checked. Nothing is raised.
              await this.raise(ep, r, v.openTitle, v.openDetail, now, false, dk);
            }
            if (!ep.customerId) continue;
            const gk = driftGroupKeyOf(r.key, ep.customerId, x.policyId);
            const b = buckets.get(gk) ?? { rule: { id: r.id, key: r.key, severity: r.severity }, tenantId: ep.tenantId, customerId: ep.customerId, policyId: x.policyId, threshold: grouping.on ? grouping.threshold : null, breaching: [], holding: [] };
            buckets.set(gk, b);
            if (v.verdict === 'breach' && alertId) b.breaching.push(alertId);
            else if (v.verdict === 'hold' && cur) b.holding.push(cur.id);
          }
          for (const dk of open.keys()) if (dk.startsWith(prefix) && !seen.has(dk)) await this.resolveOpen(dk, null, 'Closed: that security policy no longer has a history on this computer (deleted, or the computer moved business).', now);
        } catch (e) {
          this.logger.warn(`security monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
    return buckets;
  }

  /**
   * 0.142 (sec.policy-drift-grouping, §134): fold a mass drift into one
   * notification. Per monitor, customer and policy (driftGroupKeyOf),
   * drift-alerts.ts driftGroupDecision says raise, hold or clear. A group
   * alert has no computer: it names the policy by id and a count, and its
   * computers' own alerts (unchanged, each on its own record) are its
   * children, so notifyOne tells nobody about them while it is open and
   * resolve() releases them when it clears. Computers counted only as
   * unknown are never adopted, and a group never raises or resolves a
   * computer's alert. A group whose monitor stopped grouping, or is gone,
   * clears (no bucket says otherwise).
   */
  private async groupPolicyDrift(buckets: Map<string, DriftBucket>, now: Date) {
    const groups = await this.prisma.monitorAlert.findMany({ where: { kind: DRIFT_GROUP_KIND, state: { not: 'RESOLVED' } } });
    const openBy = new Map(groups.map((g) => [g.dedupKey, g]));
    for (const key of new Set([...buckets.keys(), ...openBy.keys()])) {
      try {
        const b = buckets.get(key);
        const cur = openBy.get(key);
        const d = driftGroupDecision({ breaching: b?.breaching.length ?? 0, holding: b?.holding.length ?? 0, threshold: b?.threshold ?? null, open: !!cur });
        if (d === 'none') continue;
        if (d === 'clear') {
          if (cur) {
            await this.resolve(cur, null, b?.threshold == null ? 'Cleared: the monitor no longer groups security policy drift.' : `Cleared: ${b.breaching.length} computers still not compliant with this policy; each is told about on its own.`, now,
              b?.threshold == null ? recovery({ by: 'monitor', now, basis: 'condition_gone' }) : recovery({ by: 'monitor', now, value: b.breaching.length, basis: 'reading' }));
          }
          continue;
        }
        const bb = b!;
        const group = driftGroupAlert({ policyId: bb.policyId, breaching: bb.breaching.length, threshold: bb.threshold! });
        // 0.281 (§288): how many computers are out of this policy this pass, against the grouping threshold.
        const shown = { title: group.title, detail: { ...group.detail, evidence: evidence({ metric: 'security_policy.computers_not_compliant', value: bb.breaching.length, threshold: bb.threshold, unit: 'count', subject: bb.policyId, observedAt: now, source: 'security_score', now }) } };
        let id = cur?.id;
        if (d === 'raise') {
          try {
            const a = await this.prisma.monitorAlert.create({
              data: {
                tenantId: bb.tenantId, customerId: bb.customerId, ruleId: bb.rule.id, ruleKey: bb.rule.key, kind: DRIFT_GROUP_KIND, dedupKey: key,
                severity: bb.rule.severity as Severity, title: shown.title.slice(0, 300), detail: shown.detail as Prisma.InputJsonValue,
                firstSeenAt: now, lastSeenAt: now, notifyFrom: now, nextCheckAt: now,
                events: { create: { type: 'raised', detail: { grouped: bb.breaching.length, policyId: bb.policyId } } },
              },
            });
            id = a.id;
          } catch (e) { if ((e as { code?: string }).code !== 'P2002') throw e; continue; }
        } else if (cur && cur.title !== shown.title.slice(0, 300)) {
          // 0.281 (§288): never over a newer pass's write.
          await this.prisma.monitorAlert.updateMany({ where: { id: cur.id, lastSeenAt: { lte: now } }, data: { title: shown.title.slice(0, 300), detail: shown.detail as Prisma.InputJsonValue, lastSeenAt: now } });
        }
        if (!id || !bb.breaching.length) continue;
        // Adopt only computers in breach, only open alerts of this monitor and customer, never one already under this group.
        const adopt = await this.prisma.monitorAlert.findMany({ where: { id: { in: bb.breaching }, state: { not: 'RESOLVED' }, ruleKey: bb.rule.key, customerId: bb.customerId, OR: [{ parentId: null }, { parentId: { not: id } }] }, select: { id: true } });
        if (!adopt.length) continue;
        await this.prisma.monitorAlert.updateMany({ where: { id: { in: adopt.map((x) => x.id) } }, data: { parentId: id } });
        await this.prisma.monitorAlertEvent.createMany({ data: adopt.map((x) => ({ alertId: x.id, type: 'grouped', detail: { groupAlertId: id } })) });
      } catch (e) {
        this.logger.warn(`security policy drift group ${key}: ${(e as Error).message}`);
      }
    }
  }

  /**
   * 0.239 (mon.disk-forecast, §235): DISK_FORECAST, from the volume history
   * the metric store keeps (EndpointDiskSample, one row per volume per
   * inventory pass) — read here with findMany and written nowhere — and the
   * newest inventory pass's sizes for the alert's free space. engine.ts picks
   * the drives, disk-forecast.ts forecasts and forecast-alerts.ts decides. A
   * breach raises, or rewrites a changed title (not a repeat: the same history
   * is read again every pass); a clear resolves; a hold leaves things as they
   * are, so missing evidence never raises or clears. A drive no longer covered
   * closes its alert.
   */
  private async evaluateForecastRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string }>, now: Date) {
    const ids = work.map((w) => w.ep.id);
    const since = new Date(now.getTime() - FORECAST_READ_DAYS * 86_400_000);
    const samples = new Map<string, Map<string, { t: number; used: number }[]>>();
    const sizes = new Map<string, Map<string, { freeMb: number | null; totalMb: number | null; fsType: string | null; readOnly: boolean | null }>>();
    for (let i = 0; i < ids.length; i += 200) {
      const chunk = ids.slice(i, i + 200);
      const rows = await this.prisma.endpointDiskSample.findMany({
        where: { endpointId: { in: chunk }, at: { gte: since, lte: now } },
        select: { endpointId: true, at: true, drive: true, used: true },
        orderBy: [{ endpointId: 'asc' }, { at: 'asc' }],
        take: chunk.length * 32 * 200,
      });
      for (const r of rows) {
        const byDrive = samples.get(r.endpointId) ?? new Map<string, { t: number; used: number }[]>();
        const l = byDrive.get(r.drive) ?? [];
        l.push({ t: r.at.getTime(), used: r.used });
        byDrive.set(r.drive, l); samples.set(r.endpointId, byDrive);
      }
      for (const r of await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: chunk } }, select: { endpointId: true, disks: true } })) {
        const m = new Map<string, { freeMb: number | null; totalMb: number | null; fsType: string | null; readOnly: boolean | null }>();
        for (const d of Array.isArray(r.disks) ? r.disks.slice(0, 64) : []) {
          const x = (d ?? {}) as Record<string, unknown>;
          // 0.246 (§243): keyed as engine.ts reads the volume (volumeOf): a letter
          // upper-cased, a mount as it is (`/Data` and `/data` are two volumes).
          const v = volumeOf(x.drive, DRIVE_LETTER);
          if (!v || m.has(v.id)) continue;
          const mb = (n: unknown) => (typeof n === 'number' && Number.isFinite(n) && n >= 0 ? Math.floor(n / 1_048_576) : null);
          m.set(v.id, { freeMb: mb(x.freeBytes), totalMb: mb(x.totalBytes), fsType: typeof x.fsType === 'string' ? x.fsType : null, readOnly: typeof x.readOnly === 'boolean' ? x.readOnly : null });
        }
        sizes.set(r.endpointId, m);
      }
    }
    for (const { ep, rules } of work) {
      const byDrive = samples.get(ep.id) ?? new Map<string, { t: number; used: number }[]>();
      const size = sizes.get(ep.id);
      // 0.300 (mon.posix-mount-point-length): a series that is only the old
      // 16-character cut of a mount now reported in full is not forecast.
      const stale = supersededCuts(size?.keys() ?? []);
      const volumes = [...byDrive.entries()].filter(([drive]) => !stale.has(drive)).map(([drive, points]) => { const v = volumeOf(drive, DRIVE_LETTER); return { drive, points, ...((v && size?.get(v.id)) ?? {}) }; });
      for (const r of rules) {
        try {
          const v = evaluateForecast(r, ep, volumes, now);
          if (v.verdict === 'skip') continue;
          const covered = new Set<string>();
          for (const d of v.drives) {
            covered.add(d.dedupKey);
            const cur = open.get(d.dedupKey);
            if (d.v.verdict === 'breach') {
              if (!cur || cur.title !== d.v.title.slice(0, 300)) await this.raise(ep, r, d.v.title, d.v.detail, now, false, d.dedupKey);
            } else if (d.v.verdict === 'ok' && cur) {
              // 0.281 (§288): no reading in the recovery: a forecast is not a measurement (alert-questions.ts), so it is recorded as the condition gone.
              await this.resolveOpen(d.dedupKey, null, d.v.note, now);
            }
          }
          // A drive with no history left in the window, or no longer covered, closes its alert.
          const prefix = drivePrefixOf(r.key, ep.id);
          for (const dk of open.keys()) if (dk.startsWith(prefix) && !covered.has(dk)) await this.resolveOpen(dk, null, 'Closed: that drive has no recent history, or the monitor no longer covers it.', now);
        } catch (e) {
          this.logger.warn(`forecast monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
  }

  /**
   * 0.55: drive space, uptime, outstanding and failed updates, from stored
   * evidence. Stateless but for UPDATES_MISSING's first-seen dates: a verdict
   * raises (or rewrites an open alert's title when it changed, without
   * counting a repeat — the same evidence is read again every pass), clears,
   * or — `skip`, `hold` — leaves things as they are.
   */
  private async evaluateInventoryRules(work: { ep: Ep; rules: (RuleLike & MonitorRule)[] }[], open: Map<string, { id: string; dedupKey: string; title: string }>, now: Date) {
    const ids = work.map((w) => w.ep.id);
    const needs = (k: string) => work.filter((w) => w.rules.some((r) => r.kind === k)).map((w) => w.ep.id);
    const patchIds = new Set([...needs('UPDATES_MISSING'), ...needs('UPDATE_FAILED')]);
    const inv = new Map<string, { disks: Prisma.JsonValue; collectedAt: Date | null; lastBootAt: Date | null; uptimeSeconds: number | null; liveSampledAt: Date | null; patchPosture?: Prisma.JsonValue }>();
    for (let i = 0; i < ids.length; i += 500) {
      const chunk = ids.slice(i, i + 500);
      const rows = await this.prisma.endpointInventory.findMany({
        where: { endpointId: { in: chunk } },
        select: { endpointId: true, disks: true, collectedAt: true, lastBootAt: true, uptimeSeconds: true, liveSampledAt: true },
      });
      for (const r of rows) inv.set(r.endpointId, r);
      const withPatch = chunk.filter((id) => patchIds.has(id));
      if (withPatch.length) {
        for (const r of await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: withPatch } }, select: { endpointId: true, patchPosture: true } })) {
          const cur = inv.get(r.endpointId);
          if (cur) cur.patchPosture = r.patchPosture;
        }
      }
    }
    const failIds = needs('UPDATE_FAILED');
    const deployments = new Map<string, { resultAt: Date | null; result: unknown }[]>();
    if (failIds.length) {
      const rows = await this.prisma.actionTarget.findMany({
        where: { endpointId: { in: failIds }, resultAt: { gte: new Date(now.getTime() - DEPLOYMENT_LOOKBACK_MS) }, job: { actionId: 'windows.update.install' } },
        select: { endpointId: true, resultAt: true, result: true }, orderBy: { resultAt: 'desc' }, take: 5000,
      });
      for (const r of rows) { const l = deployments.get(r.endpointId) ?? []; l.push(r); deployments.set(r.endpointId, l); }
    }
    const missKeys = [...new Set(work.flatMap((w) => w.rules.filter((r) => r.kind === 'UPDATES_MISSING').map((r) => r.key)))];
    const seenRows = missKeys.length ? await this.prisma.endpointMonitorState.findMany({ where: { endpointId: { in: needs('UPDATES_MISSING') }, ruleKey: { in: missKeys } }, select: { endpointId: true, ruleKey: true, lastValue: true } }) : [];
    const seen = new Map(seenRows.map((s) => [`${s.endpointId}|${s.ruleKey}`, s.lastValue]));

    const verdict = async (ep: Ep, r: RuleLike & MonitorRule, dk: string, v: { verdict: string; title?: string; detail?: Record<string, unknown>; evidence?: AlertEvidence }, note: string) => {
      const cur = open.get(dk);
      if (v.verdict === 'breach') {
        // Raise, or rewrite a title that changed ("… 31 days"); the same reading again is not a repeat.
        if (!cur || cur.title !== v.title!.slice(0, 300)) await this.raise(ep, r, v.title!, v.detail ?? {}, now, false, dk);
      } else if (v.verdict === 'ok' && cur) {
        // 0.281 (§288): the clearing reading (a drive's is on its detail) is the recovery.
        await this.resolveOpen(dk, null, note, now, recoveryFrom(v.evidence ?? evidenceOf(v.detail), now));
      }
    };
    for (const { ep, rules } of work) {
      const i = inv.get(ep.id) ?? null;
      for (const r of rules) {
        try {
          if (r.kind === 'DRIVE_FREE') {
            const v = evaluateDrives(r, ep, i ? { disks: i.disks, collectedAt: i.collectedAt } : null, now);
            if (v.verdict === 'skip') continue;
            const reported = new Set<string>();
            for (const d of v.drives) {
              reported.add(d.dedupKey);
              await verdict(ep, r, d.dedupKey, d, `Cleared: ${volumeWord(d.drive)} has room again.`);
            }
            // A drive no longer reported (removed, or excluded since) closes its alert.
            const prefix = drivePrefixOf(r.key, ep.id);
            for (const dk of open.keys()) if (dk.startsWith(prefix) && !reported.has(dk)) await this.resolveOpen(dk, null, 'Closed: that drive is no longer reported, or the monitor no longer covers it.', now);
          } else if (r.kind === 'UPTIME_LONG') {
            if (!i) continue;
            await verdict(ep, r, dedupKeyOf(r.key, ep.id), evaluateUptime(r, { name: ep.name, lastBootAt: i.lastBootAt, uptimeSeconds: i.uptimeSeconds, liveSampledAt: i.liveSampledAt }, now), 'Cleared: the computer has restarted.');
          } else if (r.kind === 'UPDATES_MISSING') {
            if (!i) continue;
            const prev = seen.get(`${ep.id}|${r.key}`);
            const prevSeen = (prev && typeof prev === 'object' && !Array.isArray(prev) ? (prev as { seen?: SeenUpdates }).seen : undefined) ?? {};
            const v = evaluateMissingUpdates(r, ep.name, i.patchPosture ?? null, prevSeen, now);
            if (v.verdict === 'skip') continue;
            if (JSON.stringify(v.seen) !== JSON.stringify(prevSeen)) {
              const lastValue = { seen: v.seen } as Prisma.InputJsonValue;
              await this.prisma.endpointMonitorState.upsert({
                where: { endpointId_ruleKey: { endpointId: ep.id, ruleKey: r.key } },
                create: { endpointId: ep.id, ruleKey: r.key, lastValue }, update: { lastValue },
              });
            }
            await verdict(ep, r, dedupKeyOf(r.key, ep.id), v, 'Cleared: no security or critical update has been outstanding that long.');
          } else if (r.kind === 'UPDATE_FAILED') {
            if (!i && !deployments.has(ep.id)) continue;
            await verdict(ep, r, dedupKeyOf(r.key, ep.id), evaluateFailedUpdates(r, ep.name, i?.patchPosture ?? null, deployments.get(ep.id) ?? [], now), 'Cleared: no failed update install in the window, or it has since installed.');
          }
        } catch (e) {
          this.logger.warn(`inventory monitor ${r.key} on ${ep.id}: ${(e as Error).message}`);
        }
      }
    }
  }

  private async correlateOutages(now: Date) {
    const eps = await this.prisma.endpoint.findMany({ where: { status: 'ACTIVE', siteId: { not: null } }, select: { id: true, siteId: true, customerId: true, tenantId: true } });
    const bySite = new Map<string, { active: number; customerId: string | null; tenantId: string | null }>();
    for (const e of eps) {
      const s = bySite.get(e.siteId!) ?? { active: 0, customerId: e.customerId, tenantId: e.tenantId };
      s.active++; bySite.set(e.siteId!, s);
    }
    // 0.286 (§293, mon.netmon-dependencies): first, a down network monitor that computers depend on is their outage parent.
    const underNetmon = await this.correlateNetworkDependencies(now);
    const offline = (await this.prisma.monitorAlert.findMany({ where: { kind: 'OFFLINE', state: { not: 'RESOLVED' }, siteId: { not: null } }, select: { id: true, siteId: true, parentId: true } }))
      .filter((a) => !underNetmon.has(a.id));
    const offBySite = new Map<string, typeof offline>();
    for (const a of offline) { const l = offBySite.get(a.siteId!) ?? []; l.push(a); offBySite.set(a.siteId!, l); }
    const outages = await this.prisma.monitorAlert.findMany({ where: { kind: 'SITE_OUTAGE', state: { not: 'RESOLVED' } } });
    const outBySite = new Map(outages.map((o) => [o.siteId ?? '', o]));
    const sites = new Set([...offBySite.keys(), ...outBySite.keys()].filter(Boolean));
    for (const siteId of sites) {
      const s = bySite.get(siteId);
      const kids = offBySite.get(siteId) ?? [];
      const cur = outBySite.get(siteId);
      const d = outageDecision({ active: s?.active ?? 0, offline: kids.length, open: !!cur });
      if (d === 'none') continue;
      // 0.281 (§288): the share of the site's computers offline, against the outage rule's share.
      const shareEv = (active: number) => evidence({ metric: 'site.offline_percent', value: active ? (100 * kids.length) / active : null, threshold: OUTAGE.raiseShare * 100, unit: 'percent', observedAt: now, source: 'server_sweep', now });
      if (d === 'clear') { if (cur) await this.resolve(cur, null, `Cleared: ${kids.length} of ${s?.active ?? 0} computers still offline.`, now, recoveryFrom(shareEv(s?.active ?? 0), now)); continue; }
      const site = await this.prisma.site.findUnique({ where: { id: siteId }, select: { name: true } });
      const title = `Site ${site?.name ?? siteId}: ${kids.length} of ${s!.active} computers offline`;
      const detail = { offline: kids.length, active: s!.active, share: Math.round((100 * kids.length) / s!.active), evidence: shareEv(s!.active) };
      let id = cur?.id;
      if (d === 'raise') {
        try {
          const a = await this.prisma.monitorAlert.create({
            data: {
              tenantId: s!.tenantId, customerId: s!.customerId, siteId, ruleKey: 'site-outage', kind: 'SITE_OUTAGE', dedupKey: outageKeyOf(siteId),
              severity: 'CRITICAL', title, detail, firstSeenAt: now, lastSeenAt: now, notifyFrom: now, nextCheckAt: now,
              events: { create: { type: 'raised', detail: { grouped: kids.length } } },
            },
          });
          id = a.id;
        } catch (e) { if ((e as { code?: string }).code !== 'P2002') throw e; continue; }
      } else if (cur && (cur.title !== title)) {
        // 0.281 (§288): never over a newer pass's write.
        await this.prisma.monitorAlert.updateMany({ where: { id: cur.id, lastSeenAt: { lte: now } }, data: { title, detail, lastSeenAt: now } });
      }
      const adopt = kids.filter((k) => k.parentId !== id).map((k) => k.id);
      if (id && adopt.length) {
        await this.prisma.monitorAlert.updateMany({ where: { id: { in: adopt } }, data: { parentId: id } });
        await this.prisma.monitorAlertEvent.createMany({ data: adopt.map((alertId) => ({ alertId, type: 'grouped', detail: { outageAlertId: id } })) });
      }
    }
  }

  /**
   * 0.286 (§293): group dependents' OFFLINE alerts under their network
   * monitor's open alert (outage-dependencies.ts netmonGrouping), and release
   * those whose computer is no longer a dependent. Returns every offline alert
   * a network monitor now holds, which the site pass leaves alone. Each child
   * keeps its row, evidence and timeline; only parentId and a `grouped` (or
   * `ungrouped`) event are written.
   */
  private async correlateNetworkDependencies(now: Date): Promise<Set<string>> {
    const netAlerts = await this.prisma.monitorAlert.findMany({ where: { kind: 'NETWORK_MONITOR', state: { not: 'RESOLVED' } }, select: { id: true, dedupKey: true, customerId: true, firstSeenAt: true } });
    const open = netAlerts.filter((a) => a.dedupKey.startsWith('net:')).map((a) => ({ id: a.id, monitorId: a.dedupKey.slice(4), customerId: a.customerId, firstSeenAt: a.firstSeenAt }));
    if (!open.length) {
      // Nothing is down; anything still under a resolved network alert was released when it resolved.
      return new Set();
    }
    const deps = await this.prisma.networkMonitorDependent.findMany({ where: { monitorId: { in: open.map((o) => o.monitorId) } }, select: { monitorId: true, endpointId: true, customerId: true } });
    const offline = await this.prisma.monitorAlert.findMany({
      where: { kind: 'OFFLINE', state: { not: 'RESOLVED' }, OR: [{ endpointId: { in: [...new Set(deps.map((d) => d.endpointId))] } }, { parentId: { in: open.map((o) => o.id) } }] },
      select: { id: true, endpointId: true, customerId: true, parentId: true },
    });
    const g = netmonGrouping(open, deps, offline);
    for (const x of g.adopt) {
      await this.prisma.monitorAlert.update({ where: { id: x.alertId }, data: { parentId: x.parentId } });
      await this.prisma.monitorAlertEvent.create({ data: { alertId: x.alertId, type: 'grouped', detail: { outageAlertId: x.parentId, networkMonitorId: x.monitorId } } });
    }
    if (g.release.length) {
      await this.prisma.monitorAlert.updateMany({ where: { id: { in: g.release }, state: { not: 'RESOLVED' } }, data: { parentId: null, notifyFrom: now, nextCheckAt: now } });
      await this.prisma.monitorAlertEvent.createMany({ data: g.release.map((alertId) => ({ alertId, type: 'ungrouped', detail: { reason: 'no_longer_dependent' } })) });
    }
    return g.grouped;
  }

  // ── Notification and escalation ───────────────────────────────────────────

  private policyCache = new Map<string, { at: number; p: Policy | null }>();
  async policyFor(customerId: string | null): Promise<Policy | null> {
    const keys = [...(customerId ? [`b:${customerId}`] : []), 'global'];
    for (const k of keys) {
      const c = this.policyCache.get(k);
      let p: Policy | null;
      if (c && Date.now() - c.at < 10_000) p = c.p;
      else {
        const row = await this.prisma.monitorNotifyPolicy.findUnique({ where: { scopeKey: k } });
        p = row ? { scopeKey: row.scopeKey, levels: row.levels as unknown as NotifyLevel[], ticketing: row.ticketing as unknown as Policy['ticketing'] } : null;
        this.policyCache.set(k, { at: Date.now(), p });
      }
      if (p) return p;
    }
    return null;
  }
  forgetPolicies() { this.policyCache.clear(); }

  async notifyPass(now: Date) {
    const due = await this.prisma.monitorAlert.findMany({
      where: { state: 'OPEN', nextCheckAt: { lte: now } }, orderBy: { nextCheckAt: 'asc' }, take: 500, include: { ...VIEW_INCLUDE, parent: { select: { state: true } } },
    });
    if (!due.length) return;
    const sups = await this.prisma.monitorSuppression.findMany({ where: { revokedAt: null, endsAt: { gt: now }, startsAt: { lte: now } } });
    for (const a of due) {
      try { await this.notifyOne(a, sups, now); } catch (e) { this.logger.warn(`notify ${a.id}: ${(e as Error).message}`); }
    }
  }

  private async notifyOne(a: AlertView & { parent: { state: string } | null }, sups: Parameters<typeof suppressionFor>[1], now: Date) {
    if (a.notifyFrom > now) { await this.prisma.monitorAlert.update({ where: { id: a.id }, data: { nextCheckAt: a.notifyFrom } }); return; }
    // Grouped under an open site outage: the outage is the one notification.
    if (a.parentId && a.parent && a.parent.state !== 'RESOLVED') {
      await this.prisma.monitorAlert.update({ where: { id: a.id }, data: { nextCheckAt: new Date(now.getTime() + RECHECK_MS) } });
      return;
    }
    const sup = suppressionFor(a, sups, now);
    if (sup) {
      // Recorded and shown; nobody is told until the window ends, and the escalation clock starts then.
      await this.prisma.monitorAlert.update({ where: { id: a.id }, data: { suppressed: true, suppressionId: sup.id, notifyFrom: sup.endsAt, nextCheckAt: sup.endsAt } });
      if (!a.suppressed || a.suppressionId !== sup.id) await this.prisma.monitorAlertEvent.create({ data: { alertId: a.id, type: 'suppressed', detail: { suppressionId: sup.id, until: sup.endsAt.toISOString() } } });
      return;
    }
    if (a.suppressed) {
      await this.prisma.monitorAlert.update({ where: { id: a.id }, data: { suppressed: false, suppressionId: null } });
      await this.prisma.monitorAlertEvent.create({ data: { alertId: a.id, type: 'unsuppressed' } });
    }
    const policy = await this.policyFor(a.customerId);
    if (policy?.ticketing?.enabled && SEVERITY_RANK[a.severity as Severity] >= SEVERITY_RANK[policy.ticketing.minSeverity]) {
      // 0.292 (§298): no alert row changes here; the decision is made again on every pass until nextCheckAt moves
      // (below, after this), so the owed raise is recorded in a transaction of its own before anything else.
      await this.prisma.$transaction((tx) => this.events.owe(tx, a.id, 'alert.raised'));
      await this.events.flush(a.id);
    }
    const levels = policy?.levels ?? [];
    for (const d of dueLevels(levels, { severity: a.severity as Severity, notifyFrom: a.notifyFrom, escalationLevel: a.escalationLevel }, now)) {
      // Claim first: whoever moves escalationLevel sends; a second sweeper does not.
      // 0.292 (§298): an escalation past the first level owes alert.updated, recorded with the claim.
      const claimed = await this.prisma.$transaction(async (tx) => {
        const c = await tx.monitorAlert.updateMany({ where: { id: a.id, state: 'OPEN', escalationLevel: d.index }, data: { escalationLevel: d.index + 1, ...(d.skip ? {} : { lastNotifiedAt: now }) } });
        if (c.count && !d.skip && d.index > 0) await this.events.owe(tx, a.id, 'alert.updated');
        return c;
      });
      if (!claimed.count) return;
      if (d.skip) continue;
      const results = await this.deliverAll(d.level.destinations, 'alert.notify', a, d.index, policy!.scopeKey);
      await this.prisma.monitorAlertEvent.create({ data: { alertId: a.id, type: d.index === 0 ? 'notified' : 'escalated', detail: { level: d.index, results } as Prisma.InputJsonValue } });
      if (d.index > 0) await this.events.flush(a.id);
    }
    const fresh = await this.prisma.monitorAlert.findUnique({ where: { id: a.id }, select: { escalationLevel: true, notifyFrom: true } });
    const next = fresh && fresh.escalationLevel < levels.length ? new Date(fresh.notifyFrom.getTime() + levels[fresh.escalationLevel].afterMinutes * 60_000) : new Date(now.getTime() + RECHECK_MS);
    await this.prisma.monitorAlert.update({ where: { id: a.id }, data: { nextCheckAt: next > now ? next : new Date(now.getTime() + 60_000) } });
  }

  /**
   * POST the alert to each webhook, and mail it to each email recipient.
   * Never throws; returns one line per destination. An email goes only to a
   * recipient still confirmed in the policy's own scope (`scopeKey`), says
   * only what alertMail says, and is stopped by a `notifications` pause.
   */
  async deliverAll(dests: Destination[], type: 'alert.notify' | 'alert.resolved', a: AlertView, level: number | null, scopeKey: string) {
    const body = JSON.stringify({ source: 'rem0te', type, level, alert: webhookView(a) });
    const out: { label: string; ok: boolean; status: string }[] = [];
    for (const d of dests) {
      if (isEmailDestination(d)) {
        const mail = alertMail({
          id: a.id, title: a.title, severity: a.severity, kind: a.kind, state: a.state, firstSeenAt: a.firstSeenAt, resolvedAt: a.resolvedAt,
          computer: a.endpoint?.name ?? null, site: a.site?.name ?? null, business: a.customer?.name ?? null,
        }, type, `${this.urls.web()}/alerts?alert=${encodeURIComponent(a.id)}`);
        const [r] = await this.email.sendToRecipients([d.recipientId], scopeKey, mail, { customerId: a.customerId });
        out.push({ label: d.label, ok: r.ok, status: `email ${r.status}` });
        continue;
      }
      // 0.183 (§173, L-1): resolved, judged and pinned on every send
      // (safePost). Plain http to loopback only for the global policy, which
      // only a Platform Admin sets; a customer's destination never.
      const r = await postAlertWebhook(d.url, { 'content-type': 'application/json', 'user-agent': 'rem0te-monitoring/1' }, body, { allowLoopback: scopeKey === 'global' });
      out.push({ label: d.label, ok: r.ok, status: r.status });
    }
    return out;
  }
}

export const VIEW_INCLUDE = {
  // 0.92: lastSeenAt is the agent's last report, for the alert's freshness (alert-questions.ts).
  endpoint: { select: { id: true, name: true, hostname: true, lastSeenAt: true } },
  site: { select: { id: true, name: true } },
  customer: { select: { id: true, name: true } },
  // 0.55: the automatic PSA ticket, if one was made or tried.
  autoTicket: { select: { status: true, attempts: true, lastStatus: true, connectorKind: true, connectorScope: true, ref: true, url: true, lastAttemptAt: true, nextAttemptAt: true } },
} as const;
export type AlertView = Prisma.MonitorAlertGetPayload<{ include: typeof VIEW_INCLUDE }>;

/** What a webhook receives. Names are device-reported text. */
export function webhookView(a: AlertView) {
  return {
    id: a.id, title: a.title, severity: a.severity.toLowerCase(), state: a.state.toLowerCase(), monitor: a.ruleKey, kind: a.kind,
    business: a.customer?.name ?? null, site: a.site?.name ?? null, computer: a.endpoint?.name ?? null, computerId: a.endpointId,
    firstSeenAt: a.firstSeenAt, lastSeenAt: a.lastSeenAt, occurrences: a.occurrences, resolvedAt: a.resolvedAt,
    detail: a.detail, ticket: a.ticketId ? { id: a.ticketId, url: a.ticketUrl } : null,
  };
}
