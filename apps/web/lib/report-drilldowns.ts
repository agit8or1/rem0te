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
 * Figures with no drill, and why (shown on the page as plain text):
 *   endpoint health   its classes count open alerts under the reader's own
 *                     alert grants; the device list has no alert-grant rule
 *                     to apply them with (rep.drilldowns-health, planned);
 *   alert frequency,
 *   offline time      count alerts and episodes, not devices;
 *   software          counts per catalog entry, not per device.
 */

export const DRILLS = [
  'patch.up_to_date', 'patch.needs_updates', 'patch.coverage_gap', 'patch.stale_scan', 'patch.no_scan', 'patch.restart_pending',
  'agent.signed', 'agent.standard', 'agent.none', 'agent.no_device_secret', 'agent.silent', 'agent.non_windows_no_inventory',
  'warranty.expired', 'warranty.within_30', 'warranty.within_60', 'warranty.within_90', 'warranty.active', 'warranty.unknown',
] as const;
export type Drill = (typeof DRILLS)[number];

/** agent.silent's window, the agent coverage report's own choices (reports.service.ts SILENT_DAYS). */
export const DRILL_DAYS = [1, 3, 7, 14, 30, 90] as const;
export const DRILL_DAYS_DEFAULT = 7;

/** The report each drill comes from, as its console path. */
export const DRILL_REPORT: Record<Drill, string> = {
  'patch.up_to_date': 'patch-compliance', 'patch.needs_updates': 'patch-compliance', 'patch.coverage_gap': 'patch-compliance',
  'patch.stale_scan': 'patch-compliance', 'patch.no_scan': 'patch-compliance', 'patch.restart_pending': 'patch-compliance',
  'agent.signed': 'agent-coverage', 'agent.standard': 'agent-coverage', 'agent.none': 'agent-coverage',
  'agent.no_device_secret': 'agent-coverage', 'agent.silent': 'agent-coverage', 'agent.non_windows_no_inventory': 'agent-coverage',
  'warranty.expired': 'warranty', 'warranty.within_30': 'warranty', 'warranty.within_60': 'warranty',
  'warranty.within_90': 'warranty', 'warranty.active': 'warranty', 'warranty.unknown': 'warranty',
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
};

export const isDrill = (v: unknown): v is Drill => typeof v === 'string' && (DRILLS as readonly string[]).includes(v);
export const isDrillDays = (n: number): boolean => (DRILL_DAYS as readonly number[]).includes(n);
export const drillTakesDays = (d: Drill): boolean => d === 'agent.silent';

/**
 * The device list's link for one figure: the report's own customer and site,
 * the drill, and (for agent.silent) the report's window. Nothing else is
 * carried, so the list shows the figure's computers and no narrower set.
 */
export function drillHref(d: Drill, f: { businessId?: string | null; siteId?: string | null; silentDays?: string | number | null }): string {
  const q = new URLSearchParams();
  if (f.businessId) q.set('businessId', String(f.businessId));
  if (f.siteId) q.set('siteId', String(f.siteId));
  q.set('drill', d);
  if (drillTakesDays(d)) {
    const n = Number(f.silentDays ?? DRILL_DAYS_DEFAULT);
    q.set('drillDays', String(isDrillDays(n) ? n : DRILL_DAYS_DEFAULT));
  }
  return `/endpoints?${q.toString()}`;
}

/** The words for a drill on the list, with its window. */
export function drillText(d: Drill, days?: number | null): string {
  return d === 'agent.silent' ? `${DRILL_LABEL[d]} in ${days ?? DRILL_DAYS_DEFAULT} days` : DRILL_LABEL[d];
}
