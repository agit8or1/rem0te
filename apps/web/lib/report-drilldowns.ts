/**
 * Report drill-downs (0.174, rep.drilldowns, §164; docs/reports.md). Pure: no
 * import, no clock, no I/O. apps/web/lib/report-drilldowns.ts is a
 * byte-identical copy (§164 checks it).
 *
 * A figure on a device report (how many computers need updates, have no
 * device secret, have a warranty ending within 30 days) links to the device
 * list showing exactly those computers. "Exactly" is the point: the list does
 * not approximate the figure with one of its own filters, whose rules differ
 * (its `patches=pending` ignores how old the scan is; the report's "needs
 * updates" counts only a fresh scan). It asks the database the report's own
 * question instead: fleet-sql.ts `drillIds` classifies the list's candidates
 * with the same SQL the report counts with (`classified`), and the list keeps
 * the ones in the figure's class.
 *
 * The candidates are the list's own scope (endpointVisibilityWhere for the
 * caller, the customer and site of the link) AND ACTIVE, as the reports count
 * (devicesWhere). So a figure and its list agree for the person who opened
 * both; e2e-report-workflows.mjs proves the count for every drill.
 *
 * A drill is never part of a saved view, a rule group or a stored filter: it
 * is a link's parameter only, refused anywhere a rule is read (the list's
 * parseListFilters does not know it).
 *
 * 0.182 (rep.drilldowns-health, §172) adds the other four device reports.
 * They are not fleet-sql's `classified` CTE, so the list asks the report
 * itself (ReportsService.drillSet) and keeps its candidates that are in the
 * set; the report never widens the list and the list never widens the report:
 *   health.*     fleet-sql's `health` CTE (healthDrillIds), the open alerts
 *                counted under the reader's own alert grants exactly as the
 *                report counts them (healthInputs: alertWhere's scope). A
 *                reader without monitoring:alerts gets alerts_hidden, as on
 *                the report;
 *   alerts.*     the computers the report's alerts were raised on (its own
 *                alertRows under alertsWhere; a site-wide alert names none).
 *                The figure counts alerts, so the link says how many
 *                computers, from the same sets (`drills` on the report);
 *   offline.*    the computers with an episode in the period, those still
 *                offline, and those an enabled Offline monitor covers now or
 *                does not;
 *   software.*   the computers with a catalog entry in that state, one
 *                entry (`drillEntry`) or any.
 * Every set is also inside the report's own devicesWhere (ACTIVE, visible),
 * so a retired computer behind an old alert is in neither the link's figure
 * nor the list.
 */

export const DRILLS = [
  'patch.up_to_date', 'patch.needs_updates', 'patch.coverage_gap', 'patch.stale_scan', 'patch.no_scan', 'patch.restart_pending',
  'agent.signed', 'agent.standard', 'agent.none', 'agent.no_device_secret', 'agent.silent', 'agent.non_windows_no_inventory',
  'warranty.expired', 'warranty.within_30', 'warranty.within_60', 'warranty.within_90', 'warranty.active', 'warranty.unknown',
  // 0.182 (rep.drilldowns): the figures 0.174 left unlinked.
  'patch.fresh', 'agent.all',
  // 0.182 (rep.drilldowns-health): endpoint health's states and each of endpointHealth's reasons.
  'health.unhealthy', 'health.attention', 'health.unknown', 'health.healthy',
  'health.never_reported', 'health.silent', 'health.not_reporting', 'health.no_agent', 'health.no_scan', 'health.scan_stale',
  'health.updates_missing', 'health.restart_pending', 'health.disk_unknown', 'health.disk_critical', 'health.disk_low',
  'health.alerts_hidden', 'health.critical_alert', 'health.warning_alert',
  'alerts.raised', 'alerts.critical', 'alerts.warning', 'alerts.info', 'alerts.open',
  'offline.recorded', 'offline.still_offline', 'offline.monitored', 'offline.not_monitored',
  'software.compliant', 'software.outdated', 'software.missing', 'software.unknown',
] as const;
export type Drill = (typeof DRILLS)[number];

/** agent.silent's and health.*'s window, the reports' own "silent for" choices (reports.service.ts SILENT_DAYS). */
export const DRILL_DAYS = [1, 3, 7, 14, 30, 90] as const;
export const DRILL_DAYS_DEFAULT = 7;
/** 0.182: alerts.* and offline.*'s period, the alert reports' own choices (reports.service.ts PERIOD_DAYS). */
export const DRILL_PERIOD_DAYS = [1, 7, 30, 90, 365] as const;
export const DRILL_PERIOD_DEFAULT = 30;

/** 0.182: which reader resolves a drill: fleet-sql's drillIds (0.174's), or the report itself. */
export type DrillFamily = 'fleet' | 'health' | 'alerts' | 'offline' | 'software';
export function drillFamily(d: Drill): DrillFamily {
  const f = d.slice(0, d.indexOf('.'));
  return f === 'health' || f === 'alerts' || f === 'offline' || f === 'software' ? f : 'fleet';
}

/**
 * 0.182: the Nest token under which ReportsModule offers ReportsService to the
 * device list (useExisting). A string, so the list never imports the reports
 * service's file: that import closes a cycle through monitoring and leaves a
 * constructor argument undefined at start.
 */
export const DRILL_SET_TOKEN = 'rem0te.reports.drill-set';

/** The report each drill comes from, as its console path. */
export const DRILL_REPORT: Record<Drill, string> = {
  'patch.up_to_date': 'patch-compliance', 'patch.needs_updates': 'patch-compliance', 'patch.coverage_gap': 'patch-compliance',
  'patch.stale_scan': 'patch-compliance', 'patch.no_scan': 'patch-compliance', 'patch.restart_pending': 'patch-compliance',
  'agent.signed': 'agent-coverage', 'agent.standard': 'agent-coverage', 'agent.none': 'agent-coverage',
  'agent.no_device_secret': 'agent-coverage', 'agent.silent': 'agent-coverage', 'agent.non_windows_no_inventory': 'agent-coverage',
  'warranty.expired': 'warranty', 'warranty.within_30': 'warranty', 'warranty.within_60': 'warranty',
  'warranty.within_90': 'warranty', 'warranty.active': 'warranty', 'warranty.unknown': 'warranty',
  'patch.fresh': 'patch-compliance', 'agent.all': 'agent-coverage',
  'health.unhealthy': 'endpoint-health', 'health.attention': 'endpoint-health', 'health.unknown': 'endpoint-health', 'health.healthy': 'endpoint-health',
  'health.never_reported': 'endpoint-health', 'health.silent': 'endpoint-health', 'health.not_reporting': 'endpoint-health', 'health.no_agent': 'endpoint-health',
  'health.no_scan': 'endpoint-health', 'health.scan_stale': 'endpoint-health', 'health.updates_missing': 'endpoint-health', 'health.restart_pending': 'endpoint-health',
  'health.disk_unknown': 'endpoint-health', 'health.disk_critical': 'endpoint-health', 'health.disk_low': 'endpoint-health', 'health.alerts_hidden': 'endpoint-health',
  'health.critical_alert': 'endpoint-health', 'health.warning_alert': 'endpoint-health',
  'alerts.raised': 'alert-frequency', 'alerts.critical': 'alert-frequency', 'alerts.warning': 'alert-frequency', 'alerts.info': 'alert-frequency', 'alerts.open': 'alert-frequency',
  'offline.recorded': 'offline-time', 'offline.still_offline': 'offline-time', 'offline.monitored': 'offline-time', 'offline.not_monitored': 'offline-time',
  'software.compliant': 'software-compliance', 'software.outdated': 'software-compliance', 'software.missing': 'software-compliance', 'software.unknown': 'software-compliance',
};

/** What the list says it is showing. */
export const DRILL_LABEL: Record<Drill, string> = {
  'patch.up_to_date': 'Patch compliance: up to date (a fresh scan with nothing pending)',
  'patch.needs_updates': 'Patch compliance: need updates (a fresh scan with updates pending)',
  'patch.coverage_gap': 'Patch compliance: coverage gaps (a stale scan, or none)',
  'patch.stale_scan': 'Patch compliance: scan stale',
  'patch.no_scan': 'Patch compliance: no scan',
  'patch.restart_pending': 'Patch compliance: restart pending (on a fresh scan)',
  'agent.signed': 'Agent coverage: signed agent',
  'agent.standard': 'Agent coverage: standard agent',
  'agent.none': 'Agent coverage: no agent report',
  'agent.no_device_secret': 'Agent coverage: no device secret',
  'agent.silent': 'Agent coverage: not heard from',
  'agent.non_windows_no_inventory': 'Agent coverage: not Windows, no inventory',
  'warranty.expired': 'Warranty: expired',
  'warranty.within_30': 'Warranty: ends within 30 days',
  'warranty.within_60': 'Warranty: ends within 60 days',
  'warranty.within_90': 'Warranty: ends within 90 days',
  'warranty.active': 'Warranty: more than 90 days left',
  'warranty.unknown': 'Warranty: no end date',
  'patch.fresh': 'Patch compliance: a fresh scan (the coverage figure)',
  'agent.all': 'Agent coverage: every device in the report',
  'health.unhealthy': 'Device health: unhealthy',
  'health.attention': 'Device health: needs attention',
  'health.unknown': 'Device health: unknown (a fact is missing)',
  'health.healthy': 'Device health: healthy',
  'health.never_reported': 'Device health: never reported',
  'health.silent': 'Device health: not heard from in the silent period',
  'health.not_reporting': 'Device health: not reporting now',
  'health.no_agent': 'Device health: no agent',
  'health.no_scan': 'Device health: no Windows Update scan',
  'health.scan_stale': 'Device health: Windows Update scan out of date',
  'health.updates_missing': 'Device health: updates waiting',
  'health.restart_pending': 'Device health: restart pending',
  'health.disk_unknown': 'Device health: disk space not reported',
  'health.disk_critical': 'Device health: system disk under 5% free',
  'health.disk_low': 'Device health: system disk low',
  'health.alerts_hidden': 'Device health: alerts not visible to you',
  'health.critical_alert': 'Device health: an open critical alert',
  'health.warning_alert': 'Device health: an open warning alert',
  'alerts.raised': 'Alert frequency: devices an alert was raised on',
  'alerts.critical': 'Alert frequency: devices a critical alert was raised on',
  'alerts.warning': 'Alert frequency: devices a warning alert was raised on',
  'alerts.info': 'Alert frequency: devices an information alert was raised on',
  'alerts.open': 'Alert frequency: devices with an alert raised in the period and still open',
  'offline.recorded': 'Offline time: devices with recorded offline time',
  'offline.still_offline': 'Offline time: devices still offline',
  'offline.monitored': 'Offline time: devices an enabled Offline monitor covers now',
  'offline.not_monitored': 'Offline time: devices no enabled Offline monitor covers now',
  'software.compliant': 'Software compliance: devices where a catalog entry is compliant',
  'software.outdated': 'Software compliance: devices where a catalog entry is outdated',
  'software.missing': 'Software compliance: devices where a catalog entry is missing',
  'software.unknown': 'Software compliance: devices where a catalog entry is unknown',
};

export const isDrill = (v: unknown): v is Drill => typeof v === 'string' && (DRILLS as readonly string[]).includes(v);
/**
 * The windows a drill takes, the report's own: agent.silent and health.* the
 * "silent for" days, alerts.* and offline.* (except the two coverage drills,
 * which are now) the period; every other drill none.
 */
export function drillDaysFor(d: Drill): readonly number[] | null {
  if (d === 'agent.silent' || d.startsWith('health.')) return DRILL_DAYS;
  if (d.startsWith('alerts.') || d === 'offline.recorded' || d === 'offline.still_offline') return DRILL_PERIOD_DAYS;
  return null;
}
export const drillDaysDefault = (d: Drill): number => (drillDaysFor(d) === DRILL_PERIOD_DAYS ? DRILL_PERIOD_DEFAULT : DRILL_DAYS_DEFAULT);
export const drillTakesDays = (d: Drill): boolean => drillDaysFor(d) !== null;
/** Is `n` one of this drill's windows? (With no drill named: the silent days, as in 0.174.) */
export const isDrillDays = (n: number, d?: Drill): boolean => ((d ? drillDaysFor(d) : DRILL_DAYS) ?? []).includes(n);
/** 0.182: software.* may name one catalog entry (`drillEntry`), an id. */
export const drillTakesEntry = (d: Drill): boolean => d.startsWith('software.');
export const ENTRY_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * The device list's link for one figure: the report's own customer and site,
 * the drill, and (for agent.silent) the report's window. Nothing else is
 * carried, so the list shows the figure's computers and no narrower set.
 */
export function drillHref(d: Drill, f: { businessId?: string | null; siteId?: string | null; silentDays?: string | number | null; days?: string | number | null; entryId?: string | null }): string {
  const q = new URLSearchParams();
  if (f.businessId) q.set('businessId', String(f.businessId));
  if (f.siteId) q.set('siteId', String(f.siteId));
  q.set('drill', d);
  const allowed = drillDaysFor(d);
  if (allowed) {
    const n = Number((allowed === DRILL_PERIOD_DAYS ? f.days : f.silentDays) ?? drillDaysDefault(d));
    q.set('drillDays', String(allowed.includes(n) ? n : drillDaysDefault(d)));
  }
  if (drillTakesEntry(d) && f.entryId && ENTRY_ID_RE.test(f.entryId)) q.set('drillEntry', f.entryId);
  return `/endpoints?${q.toString()}`;
}

/** The words for a drill on the list, with its window and (software) that it is one catalog entry. */
export function drillText(d: Drill, days?: number | null, entry?: boolean): string {
  const allowed = drillDaysFor(d);
  const n = days ?? drillDaysDefault(d);
  const w = !allowed ? '' : allowed === DRILL_PERIOD_DAYS ? ` (last ${n} day${n === 1 ? '' : 's'})` : d === 'agent.silent' ? ` in ${n} days` : ` (silent after ${n} day${n === 1 ? '' : 's'})`;
  return `${DRILL_LABEL[d]}${w}${entry ? ', one catalog entry' : ''}`;
}
